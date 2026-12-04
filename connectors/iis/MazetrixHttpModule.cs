// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.
// Mazetrix — Model 1 Thin Connector for Windows Server IIS 8.0/8.5 (Server 2012/2012 R2 Remote Sidecar) & IIS 10.0+ (Server 2016/2019/2022/2025)
//
// Targets .NET Framework 4.5–4.8+ (C# 5.0 compatible with built-in Windows Server csc.exe, zero external deps).
// Guarantees:
//   - F01: Explicit TraceError alert on 401/403 connector token mismatch (never silent fail-open).
//   - F02: Bounded local TrappedCache (60s TTL, max 50k entries) prevents trapped attackers from failing open
//          under load while clean visitors always enjoy <=10ms Hard Fail-Open.
//   - F04 / F16: Real IPv4 & IPv6 CIDR TrustedProxies parsing; configurable Mazetrix:ClientIPHeader with
//          ip:port / [ipv6]:port stripping; never trusts untrusted JA4 unless Mazetrix:TrustJA4=true.
//   - F05: Safe Body Gate (<=64 KB Content-Length on auth_request, drained to EOF so ASP.NET calls
//          SetRawContent() and NEVER corrupts req.InputStream; <=16 KB chunked body forwarded ONLY on
//          418 decoy / /__mt/ branch where the real app is never invoked).
//   - P1-6: Sets resp.TrySkipIisCustomErrors = true on EVERY Mazetrix response so IIS CustomErrorModule
//          never overwrites PoW 403, fake-login 401, backoff 429, or decoy 500 pages.
//   - Direct /__mt/ delegation for PoW escape, pow.js, and Ring-3 /__mt/b/* beacons.

using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web;
using System.Web.Configuration;

namespace Mazetrix.IIS
{
    public sealed class MazetrixHttpModule : IHttpModule
    {
        private const int MaxDecoyBodyBytes = 64 * 1024;
        private const int MaxChunkedBodyBytes = 16 * 1024;
        private const int DecoyTimeoutMs = 3000;
        private const int MaxTrappedCacheEntries = 50000;
        private static readonly long TrappedCacheTtlTicks = TimeSpan.FromSeconds(60).Ticks;

        private static readonly ConcurrentDictionary<string, long> TrappedCache =
            new ConcurrentDictionary<string, long>(StringComparer.Ordinal);

        private static readonly HttpClient Client = CreateClient();

        private sealed class CidrRange
        {
            private readonly byte[] _networkBytes;
            private readonly int _prefixLength;
            private readonly AddressFamily _family;

            private CidrRange(byte[] networkBytes, int prefixLength, AddressFamily family)
            {
                _networkBytes = networkBytes;
                _prefixLength = prefixLength;
                _family = family;
            }

            public static CidrRange TryParse(string entry)
            {
                if (string.IsNullOrWhiteSpace(entry))
                    return null;
                var s = entry.Trim();
                string ipPart = s;
                int prefix = -1;
                int slash = s.IndexOf('/');
                if (slash >= 0)
                {
                    ipPart = s.Substring(0, slash).Trim();
                    var prefixStr = s.Substring(slash + 1).Trim();
                    if (!int.TryParse(prefixStr, out prefix))
                        return null;
                }
                IPAddress addr;
                if (!TryParseNormalizedIP(ipPart, out addr))
                    return null;
                var bytes = addr.GetAddressBytes();
                int maxBits = bytes.Length * 8;
                if (prefix < 0)
                    prefix = maxBits;
                if (prefix < 0 || prefix > maxBits)
                    return null;
                return new CidrRange(bytes, prefix, addr.AddressFamily);
            }

            public bool Contains(IPAddress addr)
            {
                if (addr == null || addr.AddressFamily != _family)
                    return false;
                var bytes = addr.GetAddressBytes();
                if (bytes.Length != _networkBytes.Length)
                    return false;
                int fullBytes = _prefixLength / 8;
                for (int i = 0; i < fullBytes; i++)
                {
                    if (bytes[i] != _networkBytes[i])
                        return false;
                }
                int remBits = _prefixLength % 8;
                if (remBits > 0)
                {
                    byte mask = (byte)(0xFF << (8 - remBits));
                    if ((bytes[fullBytes] & mask) != (_networkBytes[fullBytes] & mask))
                        return false;
                }
                return true;
            }
        }

        private static HttpClient CreateClient()
        {
            if (ServicePointManager.DefaultConnectionLimit < 512)
                ServicePointManager.DefaultConnectionLimit = 512;
            ServicePointManager.UseNagleAlgorithm = false;
            ServicePointManager.Expect100Continue = false;
            var handler = new HttpClientHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false
            };
            return new HttpClient(handler)
            {
                Timeout = Timeout.InfiniteTimeSpan
            };
        }

        private static string ReadSetting(string appSettingKey, string envKey, string fallback)
        {
            try
            {
                var v = WebConfigurationManager.AppSettings[appSettingKey];
                if (!string.IsNullOrWhiteSpace(v))
                    return v.Trim();
            }
            catch
            {
                // Fall back to environment variables.
            }
            var env = Environment.GetEnvironmentVariable(envKey);
            if (!string.IsNullOrWhiteSpace(env))
                return env.Trim();
            return fallback;
        }

        private static readonly string SidecarBase =
            ReadSetting("Mazetrix:SidecarUrl", "MAZETRIX_SIDECAR_URL", "http://127.0.0.1:9081").TrimEnd('/');
        private static readonly string ConnectorToken =
            ReadSetting("Mazetrix:ConnectorToken", "MAZETRIX_CONNECTOR_TOKEN", "");
        private static readonly string InternalPrefix =
            NormalizePrefix(ReadSetting("Mazetrix:InternalPrefix", "MAZETRIX_INTERNAL_PREFIX", "/__mt"));
        private static readonly bool TrustJA4 =
            string.Equals(ReadSetting("Mazetrix:TrustJA4", "MAZETRIX_TRUST_JA4", "false"), "true", StringComparison.OrdinalIgnoreCase);
        private static readonly string ClientIPHeader =
            ReadSetting("Mazetrix:ClientIPHeader", "MAZETRIX_CLIENT_IP_HEADER", "X-Forwarded-For");
        private static readonly CidrRange[] TrustedProxyRanges = ParseTrustedProxies();
        private static readonly int TimeoutMs = ParseTimeoutMs();

        private static bool TryParseNormalizedIP(string raw, out IPAddress addr)
        {
            addr = null;
            var cleaned = StripPortAndBrackets(raw);
            if (string.IsNullOrEmpty(cleaned))
                return false;
            IPAddress parsed;
            if (!IPAddress.TryParse(cleaned, out parsed))
                return false;
            // Normalize IPv4-mapped IPv6 (::ffff:10.0.0.1) so IPv4 CIDR ranges match seamlessly.
            if (parsed.AddressFamily == AddressFamily.InterNetworkV6)
            {
                var b = parsed.GetAddressBytes();
                if (b.Length == 16 &&
                    b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 &&
                    b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
                    b[8] == 0 && b[9] == 0 && b[10] == 0xFF && b[11] == 0xFF)
                {
                    parsed = new IPAddress(new byte[] { b[12], b[13], b[14], b[15] });
                }
            }
            addr = parsed;
            return true;
        }

        private static string StripPortAndBrackets(string token)
        {
            if (string.IsNullOrWhiteSpace(token))
                return "";
            var s = token.Trim().Trim('"').Trim();
            if (string.IsNullOrEmpty(s))
                return "";
            // Bracketed IPv6: [2001:db8::1] or [2001:db8::1]:443
            if (s[0] == '[')
            {
                int close = s.IndexOf(']');
                if (close <= 1)
                    return "";
                s = s.Substring(1, close - 1);
            }
            else
            {
                // IPv4 with port (e.g. CloudFront-Viewer-Address / Azure AppGW: 198.51.100.10:46532)
                int firstColon = s.IndexOf(':');
                int lastColon = s.LastIndexOf(':');
                if (firstColon > 0 && firstColon == lastColon)
                    s = s.Substring(0, firstColon);
            }
            // Strip IPv6 zone identifier if present (e.g. fe80::1%12)
            int pct = s.IndexOf('%');
            if (pct > 0)
                s = s.Substring(0, pct);
            return s.Trim();
        }

        private static CidrRange[] ParseTrustedProxies()
        {
            var raw = ReadSetting("Mazetrix:TrustedProxies", "MAZETRIX_TRUSTED_PROXIES", "");
            if (string.IsNullOrWhiteSpace(raw))
                return new CidrRange[0];
            var parts = raw.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries);
            var list = new List<CidrRange>();
            for (int i = 0; i < parts.Length; i++)
            {
                var range = CidrRange.TryParse(parts[i]);
                if (range != null)
                    list.Add(range);
            }
            return list.ToArray();
        }

        private static bool IsTrustedProxy(string ip)
        {
            if (string.IsNullOrEmpty(ip) || TrustedProxyRanges.Length == 0)
                return false;
            IPAddress parsed;
            if (!TryParseNormalizedIP(ip, out parsed))
                return false;
            for (int i = 0; i < TrustedProxyRanges.Length; i++)
            {
                if (TrustedProxyRanges[i].Contains(parsed))
                    return true;
            }
            return false;
        }

        private static string ExtractFromForwardedHeader(string headerVal, string peer)
        {
            if (string.IsNullOrWhiteSpace(headerVal))
                return peer;
            var elements = headerVal.Split(',');
            for (int i = elements.Length - 1; i >= 0; i--)
            {
                var directives = elements[i].Split(';');
                string forVal = null;
                for (int j = 0; j < directives.Length; j++)
                {
                    var d = directives[j].Trim();
                    if (d.StartsWith("for=", StringComparison.OrdinalIgnoreCase))
                    {
                        forVal = d.Substring(4).Trim();
                        break;
                    }
                }
                if (string.IsNullOrEmpty(forVal))
                    return peer;
                IPAddress parsed;
                if (!TryParseNormalizedIP(forVal, out parsed))
                    return peer;
                var normalized = parsed.ToString();
                if (!IsTrustedProxy(normalized))
                    return normalized;
            }
            return peer;
        }

        private static string ResolveClientIP(HttpRequest req)
        {
            IPAddress peerAddr;
            var rawPeer = (req.UserHostAddress ?? "").Trim();
            var peer = TryParseNormalizedIP(rawPeer, out peerAddr) ? peerAddr.ToString() : rawPeer;
            if (!IsTrustedProxy(peer))
                return peer;

            var hdrName = string.IsNullOrWhiteSpace(ClientIPHeader) ? "X-Forwarded-For" : ClientIPHeader;
            var hdrVal = req.Headers[hdrName];
            if (string.IsNullOrWhiteSpace(hdrVal) && !hdrName.Equals("X-Forwarded-For", StringComparison.OrdinalIgnoreCase))
            {
                hdrName = "X-Forwarded-For";
                hdrVal = req.Headers[hdrName];
            }
            if (string.IsNullOrWhiteSpace(hdrVal))
                return peer;

            if (hdrName.Equals("Forwarded", StringComparison.OrdinalIgnoreCase))
                return ExtractFromForwardedHeader(hdrVal, peer);

            var parts = hdrVal.Split(',');
            for (int i = parts.Length - 1; i >= 0; i--)
            {
                IPAddress parsed;
                if (!TryParseNormalizedIP(parts[i], out parsed))
                    return peer;
                var cand = parsed.ToString();
                if (!IsTrustedProxy(cand))
                    return cand;
            }
            return peer;
        }

        private static string ResolveScheme(HttpRequest req, string peerIP)
        {
            if (req.IsSecureConnection)
                return "https";
            if (!IsTrustedProxy(peerIP))
                return "http";

            var xfp = req.Headers["X-Forwarded-Proto"];
            if (!string.IsNullOrWhiteSpace(xfp))
            {
                // Evaluate the rightmost non-empty hop (closest trusted proxy), matching gateway.go.
                var hops = xfp.Split(',');
                for (int i = hops.Length - 1; i >= 0; i--)
                {
                    var hop = hops[i].Trim();
                    if (string.IsNullOrEmpty(hop))
                        continue;
                    if (hop.Equals("https", StringComparison.OrdinalIgnoreCase))
                        return "https";
                    if (hop.Equals("http", StringComparison.OrdinalIgnoreCase))
                        return "http";
                    break;
                }
            }
            var cfProto = req.Headers["CloudFront-Forwarded-Proto"];
            if (!string.IsNullOrWhiteSpace(cfProto) && cfProto.Trim().Equals("https", StringComparison.OrdinalIgnoreCase))
                return "https";
            if (!string.IsNullOrEmpty(req.Headers["X-ARR-SSL"]))
                return "https";
            var feh = req.Headers["Front-End-Https"];
            if (!string.IsNullOrWhiteSpace(feh) && feh.Trim().Equals("on", StringComparison.OrdinalIgnoreCase))
                return "https";
            var xfSsl = req.Headers["X-Forwarded-Ssl"];
            if (!string.IsNullOrWhiteSpace(xfSsl) && xfSsl.Trim().Equals("on", StringComparison.OrdinalIgnoreCase))
                return "https";
            var cfVisitor = req.Headers["CF-Visitor"];
            if (!string.IsNullOrWhiteSpace(cfVisitor) && cfVisitor.IndexOf("\"https\"", StringComparison.OrdinalIgnoreCase) >= 0)
                return "https";
            var fwd = req.Headers["Forwarded"];
            if (!string.IsNullOrWhiteSpace(fwd) && fwd.IndexOf("proto=https", StringComparison.OrdinalIgnoreCase) >= 0)
                return "https";
            return "http";
        }

        private static string NormalizePrefix(string p)
        {
            if (string.IsNullOrWhiteSpace(p))
                return "/__mt/";
            p = p.Trim();
            if (!p.StartsWith("/", StringComparison.Ordinal))
                p = "/" + p;
            if (!p.EndsWith("/", StringComparison.Ordinal))
                p += "/";
            return p;
        }

        private static int ParseTimeoutMs()
        {
            var raw = ReadSetting("Mazetrix:TimeoutMs", "MAZETRIX_TIMEOUT_MS", "10");
            int ms;
            return int.TryParse(raw, out ms) && ms > 0 ? ms : 10;
        }

        private static bool IsTrappedCached(string ip)
        {
            if (string.IsNullOrEmpty(ip))
                return false;
            long exp;
            if (!TrappedCache.TryGetValue(ip, out exp))
                return false;
            if (DateTime.UtcNow.Ticks < exp)
                return true;
            long removed;
            TrappedCache.TryRemove(ip, out removed);
            return false;
        }

        private static void MarkTrappedCached(string ip)
        {
            if (string.IsNullOrEmpty(ip))
                return;
            if (TrappedCache.Count >= MaxTrappedCacheEntries)
                TrappedCache.Clear();
            TrappedCache[ip] = DateTime.UtcNow.Ticks + TrappedCacheTtlTicks;
        }

        public void Init(HttpApplication context)
        {
            var helper = new EventHandlerTaskAsyncHelper(OnBeginRequestAsync);
            context.AddOnBeginRequestAsync(helper.BeginEventHandler, helper.EndEventHandler);
        }

        private static readonly string[] ForwardClientHeaders = new[]
        {
            "Accept-Encoding",
            "Sec-Fetch-Mode",
            "Sec-Fetch-Dest",
            "Sec-Fetch-Site",
            "Sec-CH-UA",
            "Sec-CH-UA-Mobile",
            "Sec-CH-UA-Platform",
            "X-Client-Trace",
            "X-Request-Trace-Id",
            "X-Correlation-Ref",
            "X-Edge-Context",
            "X-App-Trace-Ref",
            "X-Telemetry-Ref",
            "X-Session-Trace",
            "X-Api-Version",
            "X-Api-Key",
            "X-Amz-Security-Token",
            "Signature-Input",
            "Signature",
            "Signature-Agent",
            // Enterprise WAF / CDN / ARR client-IP & routing headers (validated by sidecar trusted_proxies gate)
            "Incap-Client-IP",
            "CF-Connecting-IP",
            "True-Client-IP",
            "X-Client-IP",
            "X-Real-IP",
            "CloudFront-Viewer-Address",
            "Forwarded",
            "X-Forwarded-Host",
            "X-Forwarded-Prefix",
            "X-ARR-SSL",
            "X-Forwarded-Proto",
            "CloudFront-Forwarded-Proto",
            "CF-Visitor",
            "Front-End-Https",
            "X-Forwarded-Ssl"
        };

        private static void PopulateCommonHeaders(HttpRequestMessage msg, HttpRequest req, string rawUrl)
        {
            var rawPeer = (req.UserHostAddress ?? "").Trim();
            IPAddress peerAddr;
            var peerIP = TryParseNormalizedIP(rawPeer, out peerAddr) ? peerAddr.ToString() : rawPeer;
            var incomingXff = req.Headers["X-Forwarded-For"];
            var chainedXff = string.IsNullOrEmpty(incomingXff)
                ? peerIP
                : (string.IsNullOrEmpty(peerIP) ? incomingXff : incomingXff + ", " + peerIP);

            msg.Headers.TryAddWithoutValidation("X-Mazetrix-Orig-Method", req.HttpMethod);
            msg.Headers.TryAddWithoutValidation("X-Mazetrix-Orig-URI", rawUrl);
            msg.Headers.TryAddWithoutValidation("X-Mazetrix-Orig-Host", req.Headers["Host"] ?? "");
            msg.Headers.TryAddWithoutValidation("X-Mazetrix-Client-IP", peerIP);
            if (!string.IsNullOrEmpty(chainedXff))
                msg.Headers.TryAddWithoutValidation("X-Mazetrix-Forwarded-For", chainedXff);
            msg.Headers.TryAddWithoutValidation("X-Mazetrix-Scheme", ResolveScheme(req, peerIP));
            msg.Headers.TryAddWithoutValidation("X-Mazetrix-User-Agent", req.UserAgent ?? "");
            msg.Headers.TryAddWithoutValidation("X-Mazetrix-Accept", req.Headers["Accept"] ?? "");
            msg.Headers.TryAddWithoutValidation("X-Mazetrix-Accept-Lang", req.Headers["Accept-Language"] ?? "");
            foreach (var hdrName in ForwardClientHeaders)
            {
                var val = req.Headers[hdrName];
                if (!string.IsNullOrEmpty(val))
                    msg.Headers.TryAddWithoutValidation(hdrName, val);
            }
            if (!string.IsNullOrEmpty(req.ContentType))
                msg.Headers.TryAddWithoutValidation("X-Mazetrix-Content-Type", req.ContentType);
            if (!string.IsNullOrEmpty(req.Headers["Cookie"]))
                msg.Headers.TryAddWithoutValidation("X-Mazetrix-Cookie", req.Headers["Cookie"]);
            if (!string.IsNullOrEmpty(req.Headers["Authorization"]))
                msg.Headers.TryAddWithoutValidation("X-Mazetrix-Auth", req.Headers["Authorization"]);
            if (TrustJA4 && !string.IsNullOrEmpty(req.Headers["X-JA4-Fingerprint"]))
                msg.Headers.TryAddWithoutValidation("X-Mazetrix-JA4", req.Headers["X-JA4-Fingerprint"]);
            if (!string.IsNullOrEmpty(ConnectorToken))
                msg.Headers.TryAddWithoutValidation("X-Mazetrix-Connector-Token", ConnectorToken);
        }

        private static bool IsChunkedTransfer(HttpRequest req)
        {
            var te = req.Headers["Transfer-Encoding"];
            return !string.IsNullOrEmpty(te) && te.IndexOf("chunked", StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private static bool IsInspectableBody(HttpRequest req)
        {
            var m = req.HttpMethod ?? "";
            if (!m.Equals("POST", StringComparison.OrdinalIgnoreCase) &&
                !m.Equals("PUT", StringComparison.OrdinalIgnoreCase) &&
                !m.Equals("PATCH", StringComparison.OrdinalIgnoreCase))
                return false;
            // P0 safety: Before /v1/auth_request ("allow" path), ONLY inspect bodies with known
            // ContentLength <= MaxDecoyBodyBytes so we always read GetBufferedInputStream() to EOF
            // and ASP.NET calls SetRawContent(), preserving 100% of req.InputStream for the real app.
            // Chunked transfers (unknown length) are inspected ONLY in the 418 decoy / /__mt/ branch.
            if (req.ContentLength <= 0 || req.ContentLength > MaxDecoyBodyBytes)
                return false;
            var ct = (req.ContentType ?? "").ToLowerInvariant();
            return ct.IndexOf("application/json", StringComparison.Ordinal) >= 0 ||
                   ct.IndexOf("application/x-www-form-urlencoded", StringComparison.Ordinal) >= 0 ||
                   ct.IndexOf("text/plain", StringComparison.Ordinal) >= 0 ||
                   ct.IndexOf("application/xml", StringComparison.Ordinal) >= 0 ||
                   ct.IndexOf("text/xml", StringComparison.Ordinal) >= 0;
        }

        // F05: Read via GetBufferedInputStream() all the way to EOF so .NET HttpBufferlessInputStream
        // calls SetRawContent() and downstream ASP.NET WebForms/MVC never sees a truncated InputStream.
        private static byte[] ReadBufferedBodyToEofSafe(HttpRequest req)
        {
            if (req.ContentLength <= 0 || req.ContentLength > MaxDecoyBodyBytes)
                return new byte[0];
            try
            {
                using (var src = req.GetBufferedInputStream())
                using (var ms = new MemoryStream(req.ContentLength))
                {
                    var buf = new byte[4096];
                    int n;
                    while ((n = src.Read(buf, 0, buf.Length)) > 0)
                    {
                        if (ms.Length < MaxDecoyBodyBytes)
                        {
                            int toWrite = (int)Math.Min(n, MaxDecoyBodyBytes - ms.Length);
                            ms.Write(buf, 0, toWrite);
                        }
                    }
                    return ms.ToArray();
                }
            }
            catch
            {
                return new byte[0];
            }
        }

        // P2-7: Bounded decoy-only body read (called ONLY after 418 or on /__mt/, never on allow path).
        // Supports both known Content-Length (<=64 KB) and chunked POST/PUT/PATCH (<=16 KB).
        private static byte[] ReadDecoyBodyBounded(HttpRequest req)
        {
            int maxBytes;
            if (req.ContentLength > 0)
            {
                if (req.ContentLength > MaxDecoyBodyBytes)
                    return new byte[0];
                maxBytes = Math.Min(req.ContentLength, MaxDecoyBodyBytes);
            }
            else if (IsChunkedTransfer(req))
            {
                maxBytes = MaxChunkedBodyBytes;
            }
            else
            {
                return new byte[0];
            }

            try
            {
                using (var src = req.GetBufferedInputStream())
                using (var ms = new MemoryStream())
                {
                    var buf = new byte[4096];
                    int remaining = maxBytes;
                    int n;
                    while (remaining > 0 && (n = src.Read(buf, 0, Math.Min(buf.Length, remaining))) > 0)
                    {
                        ms.Write(buf, 0, n);
                        remaining -= n;
                    }
                    return ms.ToArray();
                }
            }
            catch
            {
                return new byte[0];
            }
        }

        private static void WriteLocal429(HttpApplication app, HttpResponse resp)
        {
            resp.Clear();
            // P1-6: Prevent IIS CustomErrorModule from replacing Mazetrix 429 response with a static error page.
            resp.TrySkipIisCustomErrors = true;
            resp.StatusCode = 429;
            resp.ContentType = "application/json";
            resp.AddHeader("Retry-After", "20");
            resp.AddHeader("Cache-Control", "private, no-store");
            resp.AddHeader("CDN-Cache-Control", "no-store");
            resp.AddHeader("Surrogate-Control", "no-store");
            resp.BinaryWrite(Encoding.UTF8.GetBytes("{\"error\":\"rate_limited\",\"retry_after\":20}\n"));
            app.CompleteRequest();
        }

        private async Task OnBeginRequestAsync(object sender, EventArgs e)
        {
            var app = (HttpApplication)sender;
            var req = app.Context.Request;
            var resp = app.Context.Response;
            var rawUrl = string.IsNullOrEmpty(req.RawUrl) ? "/" : req.RawUrl;
            var clientIP = ResolveClientIP(req);
            var isInternalMt = rawUrl.StartsWith(InternalPrefix, StringComparison.OrdinalIgnoreCase);

            byte[] bodyBytes = null;
            bool inspectBody = !isInternalMt && IsInspectableBody(req);
            if (inspectBody)
                bodyBytes = ReadBufferedBodyToEofSafe(req);

            try
            {
                if (!isInternalMt)
                {
                    using (var cts = new CancellationTokenSource(inspectBody ? Math.Max(TimeoutMs, 15) : TimeoutMs))
                    using (var msg = new HttpRequestMessage(inspectBody ? HttpMethod.Post : HttpMethod.Get, SidecarBase + "/v1/auth_request"))
                    {
                        PopulateCommonHeaders(msg, req, rawUrl);
                        if (inspectBody && bodyBytes != null && bodyBytes.Length > 0)
                        {
                            msg.Content = new ByteArrayContent(bodyBytes);
                            MediaTypeHeaderValue parsed;
                            if (!string.IsNullOrEmpty(req.ContentType) && MediaTypeHeaderValue.TryParse(req.ContentType, out parsed))
                                msg.Content.Headers.ContentType = parsed;
                        }
                        using (var res = await Client.SendAsync(msg, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false))
                        {
                            int code = (int)res.StatusCode;
                            if (code == 401 || code == 403)
                            {
                                Trace.TraceError("Mazetrix MISCONFIG: sidecar rejected connector auth (HTTP " + code + ") — verify Mazetrix:ConnectorToken");
                                return;
                            }
                            if (code >= 500)
                            {
                                if (IsTrappedCached(clientIP))
                                    WriteLocal429(app, resp);
                                return;
                            }
                            if (code != 418)
                                return;
                            IEnumerable<string> cacheTrapVals;
                            if (res.Headers.TryGetValues("X-Mazetrix-Cache-Trap", out cacheTrapVals))
                            {
                                foreach (var v in cacheTrapVals)
                                {
                                    if (string.Equals(v, "1", StringComparison.Ordinal))
                                    {
                                        MarkTrappedCached(clientIP);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }

                // Direct /__mt/* endpoint OR Challenge/Deceive action
                using (var dcts = new CancellationTokenSource(DecoyTimeoutMs))
                using (var dmsg = new HttpRequestMessage(new HttpMethod(req.HttpMethod), SidecarBase + "/v1/decoy" + rawUrl))
                {
                    PopulateCommonHeaders(dmsg, req, rawUrl);
                    if (req.HttpMethod.Equals("POST", StringComparison.OrdinalIgnoreCase) ||
                        req.HttpMethod.Equals("PUT", StringComparison.OrdinalIgnoreCase) ||
                        req.HttpMethod.Equals("PATCH", StringComparison.OrdinalIgnoreCase))
                    {
                        if (bodyBytes == null)
                            bodyBytes = ReadDecoyBodyBounded(req);
                        if (bodyBytes.Length > 0)
                        {
                            dmsg.Content = new ByteArrayContent(bodyBytes);
                            MediaTypeHeaderValue parsed;
                            if (!string.IsNullOrEmpty(req.ContentType) && MediaTypeHeaderValue.TryParse(req.ContentType, out parsed))
                                dmsg.Content.Headers.ContentType = parsed;
                        }
                    }

                    using (var dres = await Client.SendAsync(dmsg, dcts.Token).ConfigureAwait(false))
                    {
                        resp.Clear();
                        // P1-6: Prevent IIS CustomErrorModule from overwriting PoW 403, fake-login 401, backoff 429, or decoy 500 pages.
                        resp.TrySkipIisCustomErrors = true;
                        resp.StatusCode = (int)dres.StatusCode;
                        if (dres.Content.Headers.ContentType != null)
                            resp.ContentType = dres.Content.Headers.ContentType.ToString();
                        foreach (var hdr in dres.Headers)
                        {
                            if (hdr.Key.Equals("Retry-After", StringComparison.OrdinalIgnoreCase) ||
                                hdr.Key.Equals("Location", StringComparison.OrdinalIgnoreCase) ||
                                hdr.Key.Equals("Cache-Control", StringComparison.OrdinalIgnoreCase) ||
                                hdr.Key.Equals("CDN-Cache-Control", StringComparison.OrdinalIgnoreCase) ||
                                hdr.Key.Equals("Cloudflare-CDN-Cache-Control", StringComparison.OrdinalIgnoreCase) ||
                                hdr.Key.Equals("Surrogate-Control", StringComparison.OrdinalIgnoreCase) ||
                                hdr.Key.Equals("Set-Cookie", StringComparison.OrdinalIgnoreCase) ||
                                hdr.Key.Equals("X-Robots-Tag", StringComparison.OrdinalIgnoreCase) ||
                                hdr.Key.Equals("Content-Security-Policy", StringComparison.OrdinalIgnoreCase) ||
                                hdr.Key.Equals("X-AI-Policy", StringComparison.OrdinalIgnoreCase) ||
                                hdr.Key.Equals("X-Api-Version", StringComparison.OrdinalIgnoreCase) ||
                                hdr.Key.Equals("X-Accel-Buffering", StringComparison.OrdinalIgnoreCase) ||
                                hdr.Key.Equals("WWW-Authenticate", StringComparison.OrdinalIgnoreCase) ||
                                hdr.Key.Equals("Content-Disposition", StringComparison.OrdinalIgnoreCase))
                            {
                                foreach (var v in hdr.Value)
                                    resp.AddHeader(hdr.Key, v);
                            }
                        }
                        if (dres.Content.Headers.ContentDisposition != null)
                        {
                            resp.AddHeader("Content-Disposition", dres.Content.Headers.ContentDisposition.ToString());
                        }
                        else
                        {
                            IEnumerable<string> cdVals;
                            if (dres.Content.Headers.TryGetValues("Content-Disposition", out cdVals))
                            {
                                foreach (var v in cdVals)
                                    resp.AddHeader("Content-Disposition", v);
                            }
                        }
                        var bytes = await dres.Content.ReadAsByteArrayAsync().ConfigureAwait(false);
                        resp.BinaryWrite(bytes);
                        app.CompleteRequest();
                    }
                }
            }
            catch
            {
                // F02: Keep known-trapped IPs contained on timeout; unknown/clean users remain 100% Hard Fail-Open.
                if (!isInternalMt && IsTrappedCached(clientIP))
                    WriteLocal429(app, resp);
            }
        }

        public void Dispose() { }
    }
}
