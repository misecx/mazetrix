// Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.
// Mazetrix — Model 1 (Add-on) Pure Java Servlet Filter for Apache Tomcat / Jetty / WebLogic
//
// Zero external dependencies (JDK 8+ stdlib + Servlet API only).
// Compatibility:
//   - Tomcat 10.x / 11.x (Jakarta EE 9+): compiles directly as-is using jakarta.servlet.*.
//   - Tomcat 8.5 / 9.x / WebLogic 12c/14c (Java EE 8): replace "jakarta.servlet" with "javax.servlet"
//     (e.g. `sed 's/jakarta\.servlet/javax.servlet/g' MazetrixFilter.java > MazetrixFilterJavax.java`).
//
// Guarantees:
//   - Strict Fail-Open (default 15ms connect+read timeout): sidecar outage lets app serve normally.
//   - Local bounded TrappedCache (60s TTL, max 50k entries) prevents trapped attackers from failing open.
//   - Preserves `;jsessionid=` URL path parameters untouched on allowed requests (chain.doFilter).
//   - Forwards X-Forwarded-Prefix (or Servlet contextPath), X-Mazetrix-Connector-Token, and WAF client-IP headers.
//   - Direct /__mt/ delegation for PoW escape (POST /__mt/pow), pow.js, and Ring-3 beacons.
//   - Strips all internal X-Mazetrix-* headers from responses before returning to clients (OPSEC).

package io.github.misecx.mazetrix.connector;

import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public final class MazetrixFilter implements Filter {

    private static final int DEFAULT_TIMEOUT_MS = 15;
    private static final int DEFAULT_DECOY_TIMEOUT_MS = 3000;
    private static final int MAX_DECOY_BODY_BYTES = 64 * 1024;
    private static final int MAX_TRAPPED_CACHE = 50000;
    private static final long TRAPPED_CACHE_TTL_MS = 60_000L;

    private static final List<String> FORWARD_CLIENT_HEADERS = Arrays.asList(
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
            // Enterprise WAF / CDN / LB client-IP & routing headers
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
            "X-Forwarded-Ssl",
            "X-JA4-Fingerprint"
    );

    private static final Set<String> ALLOWED_RESPONSE_HEADERS = new HashSet<String>(Arrays.asList(
            "content-type",
            "retry-after",
            "location",
            "cache-control",
            "cdn-cache-control",
            "cloudflare-cdn-cache-control",
            "surrogate-control",
            "set-cookie",
            "x-robots-tag",
            "content-security-policy",
            "x-ai-policy",
            "x-api-version",
            "x-accel-buffering",
            "www-authenticate",
            "content-disposition"
    ));

    private final ConcurrentHashMap<String, Long> trappedCache = new ConcurrentHashMap<String, Long>();

    private ServletContext servletContext;
    private String sidecarBase = "http://127.0.0.1:9081";
    private String connectorToken = "";
    private String internalPrefix = "/__mt/";
    private String clientIPHeader = "X-Forwarded-For";
    private int timeoutMs = DEFAULT_TIMEOUT_MS;
    private int decoyTimeoutMs = DEFAULT_DECOY_TIMEOUT_MS;
    private boolean trustJA4 = false;
    private List<CidrRange> trustedProxies = new ArrayList<CidrRange>();

    @Override
    public void init(FilterConfig filterConfig) {
        this.servletContext = filterConfig.getServletContext();
        this.sidecarBase = trimTrailingSlash(readParam(filterConfig, "sidecarUrl", "MAZETRIX_SIDECAR_URL", "http://127.0.0.1:9081"));
        this.connectorToken = readParam(filterConfig, "connectorToken", "MAZETRIX_CONNECTOR_TOKEN", "");
        this.internalPrefix = normalizePrefix(readParam(filterConfig, "internalPrefix", "MAZETRIX_INTERNAL_PREFIX", "/__mt"));
        this.clientIPHeader = readParam(filterConfig, "clientIPHeader", "MAZETRIX_CLIENT_IP_HEADER", "X-Forwarded-For");
        this.timeoutMs = parsePositiveInt(readParam(filterConfig, "timeoutMs", "MAZETRIX_TIMEOUT_MS", String.valueOf(DEFAULT_TIMEOUT_MS)), DEFAULT_TIMEOUT_MS);
        this.decoyTimeoutMs = parsePositiveInt(readParam(filterConfig, "decoyTimeoutMs", "MAZETRIX_DECOY_TIMEOUT_MS", String.valueOf(DEFAULT_DECOY_TIMEOUT_MS)), DEFAULT_DECOY_TIMEOUT_MS);
        String ja4Val = readParam(filterConfig, "trustJA4", "MAZETRIX_TRUST_JA4", "false");
        this.trustJA4 = "true".equalsIgnoreCase(ja4Val) || "1".equals(ja4Val);
        String proxiesRaw = readParam(filterConfig, "trustedProxies", "MAZETRIX_TRUSTED_PROXIES", "127.0.0.1/32,::1/128");
        this.trustedProxies = parseCidrs(proxiesRaw);
    }

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        if (!(request instanceof HttpServletRequest) || !(response instanceof HttpServletResponse)) {
            chain.doFilter(request, response);
            return;
        }
        HttpServletRequest req = (HttpServletRequest) request;
        HttpServletResponse resp = (HttpServletResponse) response;

        // Preserve exact raw URI (including ;jsessionid=... and query string) for inspection,
        // while leaving the original HttpServletRequest untouched for chain.doFilter() on allow.
        String origUri = buildRawUri(req);
        String contextPath = req.getContextPath();
        String clientIP = resolveClientIP(req);
        boolean isInternalMt = isInternalPath(req.getRequestURI(), contextPath);

        if (isInternalMt) {
            if (!proxyToDecoy(req, resp, origUri)) {
                chain.doFilter(request, response);
            }
            return;
        }

        int decisionStatus = -1;
        boolean markTrap = false;
        try {
            HttpURLConnection conn = openConnection(sidecarBase + "/v1/auth_request", "GET", timeoutMs);
            populateCommonHeaders(conn, req, origUri);
            decisionStatus = conn.getResponseCode();
            if ("1".equals(conn.getHeaderField("X-Mazetrix-Cache-Trap"))) {
                markTrap = true;
            }
            drainQuietly(conn);
        } catch (IOException ex) {
            if (isTrappedCached(clientIP)) {
                writeLocal429(resp);
                return;
            }
            // Strict Fail-Open: timeout or sidecar unavailable -> let Tomcat/app serve untouched
            chain.doFilter(request, response);
            return;
        }

        if (decisionStatus == 401 || decisionStatus == 403) {
            logError("mazetrix MISCONFIG: sidecar rejected connector auth (HTTP " + decisionStatus + ") — check connectorToken");
            chain.doFilter(request, response);
            return;
        }

        if (decisionStatus >= 500) {
            if (isTrappedCached(clientIP)) {
                writeLocal429(resp);
                return;
            }
            chain.doFilter(request, response);
            return;
        }

        if (decisionStatus != 418) {
            // 200 Allow -> pass original request (with ;jsessionid= intact) to Tomcat application
            chain.doFilter(request, response);
            return;
        }

        if (markTrap) {
            markTrappedCached(clientIP);
        }

        if (!proxyToDecoy(req, resp, origUri)) {
            if (isTrappedCached(clientIP)) {
                writeLocal429(resp);
                return;
            }
            chain.doFilter(request, response);
        }
    }

    @Override
    public void destroy() {
        trappedCache.clear();
    }

    private boolean proxyToDecoy(HttpServletRequest req, HttpServletResponse resp, String origUri) {
        HttpURLConnection conn = null;
        try {
            String method = req.getMethod();
            if (method == null || method.isEmpty()) {
                method = "GET";
            }
            String target = sidecarBase + "/v1/decoy" + origUri;
            conn = openConnection(target, method, decoyTimeoutMs);
            populateCommonHeaders(conn, req, origUri);

            if ("POST".equalsIgnoreCase(method) || "PUT".equalsIgnoreCase(method) || "PATCH".equalsIgnoreCase(method)) {
                byte[] body = readBoundedBody(req, MAX_DECOY_BODY_BYTES);
                if (body.length > 0) {
                    String ct = req.getContentType();
                    if (ct != null && !ct.isEmpty()) {
                        conn.setRequestProperty("Content-Type", cleanHeader(ct));
                    }
                    conn.setDoOutput(true);
                    conn.setFixedLengthStreamingMode(body.length);
                    try (OutputStream out = conn.getOutputStream()) {
                        out.write(body);
                    }
                }
            }

            int status = conn.getResponseCode();
            resp.reset();
            resp.setStatus(status);

            for (Map.Entry<String, List<String>> entry : conn.getHeaderFields().entrySet()) {
                String name = entry.getKey();
                if (name == null) {
                    continue;
                }
                String lower = name.toLowerCase(Locale.ROOT);
                // OPSEC defense-in-depth: never forward internal X-Mazetrix-* headers to clients
                if (lower.startsWith("x-mazetrix-")) {
                    continue;
                }
                if (!ALLOWED_RESPONSE_HEADERS.contains(lower)) {
                    continue;
                }
                for (String val : entry.getValue()) {
                    if (val != null) {
                        resp.addHeader(name, val);
                    }
                }
            }

            InputStream in = (status >= 400) ? conn.getErrorStream() : conn.getInputStream();
            if (in != null) {
                try (InputStream bodyIn = in; OutputStream out = resp.getOutputStream()) {
                    byte[] buf = new byte[4096];
                    int n;
                    while ((n = bodyIn.read(buf)) != -1) {
                        out.write(buf, 0, n);
                    }
                }
            }
            return true;
        } catch (IOException ex) {
            return false;
        } finally {
            if (conn != null) {
                conn.disconnect();
            }
        }
    }

    private void populateCommonHeaders(HttpURLConnection conn, HttpServletRequest req, String origUri) {
        String peerIP = normalizeIP(req.getRemoteAddr());
        String incomingXff = getJoinedHeaders(req, "X-Forwarded-For");
        String chainedXff;
        if (incomingXff.isEmpty()) {
            chainedXff = peerIP;
        } else if (peerIP.isEmpty()) {
            chainedXff = incomingXff;
        } else {
            chainedXff = incomingXff + ", " + peerIP;
        }

        conn.setRequestProperty("X-Mazetrix-Orig-Method", cleanHeader(req.getMethod()));
        conn.setRequestProperty("X-Mazetrix-Orig-URI", origUri);
        String host = req.getHeader("Host");
        if (host == null || host.isEmpty()) {
            host = req.getServerName() + ":" + req.getServerPort();
        }
        conn.setRequestProperty("X-Mazetrix-Orig-Host", cleanHeader(host));
        conn.setRequestProperty("X-Mazetrix-Client-IP", peerIP);
        if (!chainedXff.isEmpty()) {
            conn.setRequestProperty("X-Mazetrix-Forwarded-For", chainedXff);
        }
        conn.setRequestProperty("X-Mazetrix-Scheme", resolveScheme(req, peerIP));
        setIfPresent(conn, "X-Mazetrix-User-Agent", req.getHeader("User-Agent"));
        setIfPresent(conn, "X-Mazetrix-Accept", req.getHeader("Accept"));
        setIfPresent(conn, "X-Mazetrix-Accept-Lang", req.getHeader("Accept-Language"));
        setIfPresent(conn, "X-Mazetrix-Content-Type", req.getContentType());
        setIfPresent(conn, "X-Mazetrix-Cookie", getJoinedHeaders(req, "Cookie", "; "));
        setIfPresent(conn, "X-Mazetrix-Auth", req.getHeader("Authorization"));

        for (String hdr : FORWARD_CLIENT_HEADERS) {
            setIfPresent(conn, hdr, getJoinedHeaders(req, hdr));
        }

        // Propagate X-Forwarded-Prefix from upstream proxy or Servlet contextPath for sub-path mounts
        String existingPrefix = req.getHeader("X-Forwarded-Prefix");
        if ((existingPrefix == null || existingPrefix.isEmpty())
                && req.getContextPath() != null && !req.getContextPath().isEmpty()) {
            conn.setRequestProperty("X-Forwarded-Prefix", cleanHeader(req.getContextPath()));
        }

        if (trustJA4) {
            setIfPresent(conn, "X-Mazetrix-JA4", req.getHeader("X-JA4-Fingerprint"));
        }
        if (!connectorToken.isEmpty()) {
            conn.setRequestProperty("X-Mazetrix-Connector-Token", cleanHeader(connectorToken));
        }
    }

    private boolean isInternalPath(String requestUri, String contextPath) {
        if (requestUri == null) {
            return false;
        }
        String stripped = stripContextPath(requestUri, contextPath);
        return stripped.startsWith(internalPrefix);
    }

    private static String stripContextPath(String requestUri, String contextPath) {
        if (requestUri == null || requestUri.isEmpty()) {
            return "/";
        }
        if (contextPath != null && !contextPath.isEmpty() && !"/".equals(contextPath)
                && requestUri.startsWith(contextPath)) {
            String rest = requestUri.substring(contextPath.length());
            if (rest.isEmpty()) {
                return "/";
            }
            if (rest.charAt(0) == '/') {
                return rest;
            }
            if (rest.charAt(0) == ';') {
                return "/" + rest;
            }
        }
        return requestUri;
    }

    private String buildRawUri(HttpServletRequest req) {
        // Strip non-root contextPath for Sidecar/Gateway inspection so /<ctx>/__mt/* matches /__mt/*
        // while X-Forwarded-Prefix carries the mount prefix and chain.doFilter() keeps original request intact.
        String uri = stripContextPath(req.getRequestURI(), req.getContextPath());
        String qs = req.getQueryString();
        if (qs != null && !qs.isEmpty()) {
            return cleanHeader(uri + "?" + qs);
        }
        return cleanHeader(uri);
    }

    private String resolveScheme(HttpServletRequest req, String peerIP) {
        if (req.isSecure()) {
            return "https";
        }
        if (!isTrustedProxy(peerIP)) {
            return "http";
        }
        String xfp = getJoinedHeaders(req, "X-Forwarded-Proto");
        if (!xfp.isEmpty()) {
            // Evaluate the rightmost non-empty hop (closest trusted proxy), matching gateway.go.
            String[] hops = xfp.split(",");
            for (int i = hops.length - 1; i >= 0; i--) {
                String hop = hops[i].trim();
                if (hop.isEmpty()) {
                    continue;
                }
                if ("https".equalsIgnoreCase(hop)) return "https";
                if ("http".equalsIgnoreCase(hop)) return "http";
                break;
            }
        }
        if ("https".equalsIgnoreCase(cleanHeader(req.getHeader("CloudFront-Forwarded-Proto")))) {
            return "https";
        }
        if (!cleanHeader(req.getHeader("X-ARR-SSL")).isEmpty()) {
            return "https";
        }
        if ("on".equalsIgnoreCase(cleanHeader(req.getHeader("Front-End-Https")))) {
            return "https";
        }
        if ("on".equalsIgnoreCase(cleanHeader(req.getHeader("X-Forwarded-Ssl")))) {
            return "https";
        }
        String cfv = cleanHeader(req.getHeader("CF-Visitor")).toLowerCase(Locale.ROOT);
        if (cfv.contains("\"https\"")) {
            return "https";
        }
        String fwd = getJoinedHeaders(req, "Forwarded").toLowerCase(Locale.ROOT);
        if (fwd.contains("proto=https")) {
            return "https";
        }
        return "http";
    }

    private String extractFromForwardedHeader(String headerVal, String peer) {
        if (headerVal == null || headerVal.trim().isEmpty()) {
            return peer;
        }
        String[] elements = headerVal.split(",");
        for (int i = elements.length - 1; i >= 0; i--) {
            String[] directives = elements[i].split(";");
            String forVal = null;
            for (String dir : directives) {
                String d = dir.trim();
                if (d.length() > 4 && d.substring(0, 4).equalsIgnoreCase("for=")) {
                    forVal = d.substring(4).trim();
                    break;
                }
            }
            if (forVal == null || forVal.isEmpty()) {
                return peer;
            }
            String cand = normalizeIP(forVal);
            if (cand.isEmpty() || !isValidIPLiteral(cand)) {
                return peer;
            }
            if (!isTrustedProxy(cand)) {
                return cand;
            }
        }
        return peer;
    }

    private String resolveClientIP(HttpServletRequest req) {
        String peer = normalizeIP(req.getRemoteAddr());
        if (!isTrustedProxy(peer)) {
            return peer;
        }
        String hdrName = (clientIPHeader == null || clientIPHeader.isEmpty()) ? "X-Forwarded-For" : clientIPHeader;
        String val = getJoinedHeaders(req, hdrName);
        if (val.isEmpty() && !"X-Forwarded-For".equalsIgnoreCase(hdrName)) {
            hdrName = "X-Forwarded-For";
            val = getJoinedHeaders(req, hdrName);
        }
        if (val.isEmpty()) {
            return peer;
        }
        if ("Forwarded".equalsIgnoreCase(hdrName)) {
            return extractFromForwardedHeader(val, peer);
        }
        String[] parts = val.split(",");
        for (int i = parts.length - 1; i >= 0; i--) {
            String cand = normalizeIP(parts[i]);
            if (cand.isEmpty() || !isValidIPLiteral(cand)) {
                return peer;
            }
            if (!isTrustedProxy(cand)) {
                return cand;
            }
        }
        return peer;
    }

    private static String getJoinedHeaders(HttpServletRequest req, String name) {
        return getJoinedHeaders(req, name, ", ");
    }

    private static String getJoinedHeaders(HttpServletRequest req, String name, String delimiter) {
        Enumeration<String> vals = req.getHeaders(name);
        if (vals == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        while (vals.hasMoreElements()) {
            String v = cleanHeader(vals.nextElement());
            if (v.isEmpty()) {
                continue;
            }
            if (sb.length() > 0) {
                sb.append(delimiter);
            }
            sb.append(v);
        }
        return sb.toString();
    }

    private boolean isTrustedProxy(String ip) {
        if (ip == null || ip.isEmpty() || trustedProxies.isEmpty()) {
            return false;
        }
        byte[] addrBytes = parseIPBytes(ip);
        if (addrBytes == null) {
            return false;
        }
        for (CidrRange range : trustedProxies) {
            if (range.contains(addrBytes)) {
                return true;
            }
        }
        return false;
    }

    private boolean isTrappedCached(String ip) {
        if (ip == null || ip.isEmpty()) {
            return false;
        }
        Long exp = trappedCache.get(ip);
        if (exp == null) {
            return false;
        }
        if (System.currentTimeMillis() < exp.longValue()) {
            return true;
        }
        trappedCache.remove(ip);
        return false;
    }

    private void markTrappedCached(String ip) {
        if (ip == null || ip.isEmpty()) {
            return;
        }
        if (trappedCache.size() >= MAX_TRAPPED_CACHE) {
            trappedCache.clear();
        }
        trappedCache.put(ip, Long.valueOf(System.currentTimeMillis() + TRAPPED_CACHE_TTL_MS));
    }

    private static void writeLocal429(HttpServletResponse resp) throws IOException {
        resp.reset();
        resp.setStatus(429);
        resp.setContentType("application/json");
        resp.setHeader("Retry-After", "20");
        resp.setHeader("Cache-Control", "private, no-store");
        resp.setHeader("CDN-Cache-Control", "no-store");
        resp.setHeader("Surrogate-Control", "no-store");
        byte[] payload = "{\"error\":\"rate_limited\",\"retry_after\":20}\n".getBytes(StandardCharsets.UTF_8);
        resp.setContentLength(payload.length);
        resp.getOutputStream().write(payload);
    }

    private static HttpURLConnection openConnection(String urlStr, String method, int timeout) throws IOException {
        URL url = new URL(urlStr);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setInstanceFollowRedirects(false);
        conn.setConnectTimeout(timeout);
        conn.setReadTimeout(timeout);
        if ("PATCH".equalsIgnoreCase(method)) {
            conn.setRequestMethod("POST");
            conn.setRequestProperty("X-HTTP-Method-Override", "PATCH");
        } else {
            conn.setRequestMethod(method);
        }
        return conn;
    }

    private static byte[] readBoundedBody(HttpServletRequest req, int maxBytes) throws IOException {
        try (InputStream in = req.getInputStream(); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[4096];
            int remaining = maxBytes;
            int n;
            while (remaining > 0 && (n = in.read(buf, 0, Math.min(buf.length, remaining))) != -1) {
                out.write(buf, 0, n);
                remaining -= n;
            }
            return out.toByteArray();
        }
    }

    private static void drainQuietly(HttpURLConnection conn) {
        if (conn == null) return;
        try {
            InputStream in = conn.getResponseCode() >= 400 ? conn.getErrorStream() : conn.getInputStream();
            if (in != null) {
                byte[] buf = new byte[512];
                while (in.read(buf) != -1) {
                    // Drain to allow HTTP keep-alive connection reuse
                }
                in.close();
            }
        } catch (IOException ignored) {
            conn.disconnect();
        }
    }

    private void logError(String msg) {
        if (servletContext != null) {
            servletContext.log("ERROR " + msg);
        }
    }

    private static void setIfPresent(HttpURLConnection conn, String name, String val) {
        if (val != null && !val.isEmpty()) {
            conn.setRequestProperty(name, cleanHeader(val));
        }
    }

    private static String cleanHeader(String v) {
        if (v == null) return "";
        return v.replace("\r", "").replace("\n", "").trim();
    }

    private static String readParam(FilterConfig cfg, String initName, String envName, String fallback) {
        String v = cfg.getInitParameter(initName);
        if (v != null && !v.trim().isEmpty()) {
            return v.trim();
        }
        String env = System.getenv(envName);
        if (env != null && !env.trim().isEmpty()) {
            return env.trim();
        }
        return fallback;
    }

    private static int parsePositiveInt(String v, int fallback) {
        try {
            int parsed = Integer.parseInt(v.trim());
            return parsed > 0 ? parsed : fallback;
        } catch (Exception e) {
            return fallback;
        }
    }

    private static String trimTrailingSlash(String s) {
        while (s.endsWith("/")) {
            s = s.substring(0, s.length() - 1);
        }
        return s;
    }

    private static String normalizePrefix(String p) {
        if (p == null || p.trim().isEmpty()) return "/__mt/";
        String out = p.trim();
        if (!out.startsWith("/")) out = "/" + out;
        if (!out.endsWith("/")) out = out + "/";
        return out;
    }

    private static String normalizeIP(String raw) {
        if (raw == null) return "";
        String s = raw.trim();
        if (s.startsWith("\"") && s.endsWith("\"") && s.length() >= 2) {
            s = s.substring(1, s.length() - 1).trim();
        }
        if (s.startsWith("[")) {
            int close = s.indexOf(']');
            if (close <= 1) return "";
            s = s.substring(1, close);
        } else {
            int firstColon = s.indexOf(':');
            int lastColon = s.lastIndexOf(':');
            if (firstColon > 0 && firstColon == lastColon) {
                s = s.substring(0, firstColon);
            }
        }
        int pct = s.indexOf('%');
        if (pct > 0) {
            s = s.substring(0, pct);
        }
        return s.trim();
    }

    private static boolean isValidIPLiteral(String ip) {
        if (ip == null || ip.isEmpty()) return false;
        // Avoid DNS lookups in InetAddress.getByName by verifying numeric literal syntax first.
        boolean hasColon = ip.indexOf(':') >= 0;
        boolean hasDot = ip.indexOf('.') >= 0;
        if (!hasColon && !hasDot) return false;
        for (int i = 0; i < ip.length(); i++) {
            char c = ip.charAt(i);
            boolean ok = (c >= '0' && c <= '9') || c == '.' || c == ':'
                    || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok) return false;
        }
        return parseIPBytes(ip) != null;
    }

    private static byte[] parseIPBytes(String ip) {
        try {
            if (!ip.contains(".") && !ip.contains(":")) return null;
            byte[] b = InetAddress.getByName(ip).getAddress();
            if (b.length == 16 &&
                    b[0] == 0 && b[1] == 0 && b[2] == 0 && b[3] == 0 &&
                    b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 &&
                    b[8] == 0 && b[9] == 0 && (b[10] & 0xFF) == 0xFF && (b[11] & 0xFF) == 0xFF) {
                return new byte[]{b[12], b[13], b[14], b[15]};
            }
            return b;
        } catch (Exception e) {
            return null;
        }
    }

    private static List<CidrRange> parseCidrs(String csv) {
        List<CidrRange> list = new ArrayList<CidrRange>();
        if (csv == null || csv.trim().isEmpty()) {
            return list;
        }
        for (String token : csv.split("[,;\\s]+")) {
            CidrRange range = CidrRange.tryParse(token);
            if (range != null) {
                list.add(range);
            }
        }
        return list;
    }

    private static final class CidrRange {
        private final byte[] network;
        private final int prefixBits;

        private CidrRange(byte[] network, int prefixBits) {
            this.network = network;
            this.prefixBits = prefixBits;
        }

        static CidrRange tryParse(String entry) {
            if (entry == null || entry.trim().isEmpty()) return null;
            String s = entry.trim();
            String ipPart = s;
            int prefix = -1;
            int slash = s.indexOf('/');
            if (slash >= 0) {
                ipPart = s.substring(0, slash).trim();
                try {
                    prefix = Integer.parseInt(s.substring(slash + 1).trim());
                } catch (NumberFormatException e) {
                    return null;
                }
            }
            if (!isValidIPLiteral(ipPart)) return null;
            byte[] bytes = parseIPBytes(ipPart);
            if (bytes == null) return null;
            int maxBits = bytes.length * 8;
            if (prefix < 0) prefix = maxBits;
            if (prefix > maxBits) return null;
            return new CidrRange(bytes, prefix);
        }

        boolean contains(byte[] candidate) {
            if (candidate == null || candidate.length != network.length) return false;
            int fullBytes = prefixBits / 8;
            for (int i = 0; i < fullBytes; i++) {
                if (candidate[i] != network[i]) return false;
            }
            int remBits = prefixBits % 8;
            if (remBits > 0) {
                int mask = (0xFF << (8 - remBits)) & 0xFF;
                if ((candidate[fullBytes] & mask) != (network[fullBytes] & mask)) return false;
            }
            return true;
        }
    }
}
