// Copyright (c) 2026 PhuongNA (Misoft). All rights reserved.
// Misoft Mazetrix 1.2.0 — Model 1 (Add-on) Cloudflare Worker Thin Connector
// Forwards verified Cloudflare JA4 + CF-Connecting-IP + WAF/routing/browser headers and
// bounded POST/PUT/PATCH bodies (<=8 KB on non-static routes) to Mazetrix Decision API
// with WAN-realistic Fail-Open timeout (default 200ms).

const MAX_INSPECT_BODY_BYTES = 8 * 1024;

const STATIC_EXT_RE =
  /\.(?:css|js|mjs|map|png|jpe?g|gif|webp|avif|svg|ico|woff2?|ttf|eot|otf|mp4|webm|mp3|pdf|zip)$/i;

const FORWARD_CLIENT_HEADERS = [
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
  // Cloudflare & upstream routing headers
  "CF-Connecting-IP",
  "True-Client-IP",
  "CF-Visitor",
  "CF-Ray",
  "CF-IPCountry",
  "X-Forwarded-Host",
  "X-Forwarded-Proto",
  "X-Forwarded-Prefix",
  "X-Forwarded-For",
];

function normalizePrefix(prefix) {
  let p = (prefix || "/__mt").trim();
  if (!p.startsWith("/")) p = "/" + p;
  if (!p.endsWith("/")) p += "/";
  return p;
}

function isInspectableBody(request, pathname) {
  const m = (request.method || "").toUpperCase();
  if (m !== "POST" && m !== "PUT" && m !== "PATCH") {
    return false;
  }
  if (STATIC_EXT_RE.test(pathname)) {
    return false;
  }
  const clRaw = request.headers.get("Content-Length");
  if (clRaw !== null) {
    const cl = Number.parseInt(clRaw, 10);
    if (!Number.isFinite(cl) || cl <= 0 || cl > MAX_INSPECT_BODY_BYTES) {
      return false;
    }
  }
  const ct = (request.headers.get("Content-Type") || "").toLowerCase();
  return (
    ct.includes("application/json") ||
    ct.includes("application/x-www-form-urlencoded") ||
    ct.includes("text/plain") ||
    ct.includes("application/xml") ||
    ct.includes("text/xml")
  );
}

async function readBoundedBody(request) {
  try {
    const cloned = request.clone();
    if (!cloned.body) {
      return null;
    }
    const reader = cloned.body.getReader();
    const chunks = [];
    let total = 0;
    while (total < MAX_INSPECT_BODY_BYTES) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      const remain = MAX_INSPECT_BODY_BYTES - total;
      if (value.byteLength > remain) {
        chunks.push(value.subarray(0, remain));
        total += remain;
        try {
          await reader.cancel();
        } catch (_) {}
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
    if (total === 0) return null;
    const out = new Uint8Array(total);
    let offset = 0;
    for (const c of chunks) {
      out.set(c, offset);
      offset += c.byteLength;
    }
    return out;
  } catch (_) {
    return null;
  }
}

function stripInternalHeaders(headers) {
  const outHeaders = new Headers(headers);
  for (const key of Array.from(outHeaders.keys())) {
    if (key.toLowerCase().startsWith("x-mazetrix-")) {
      outHeaders.delete(key);
    }
  }
  return outHeaders;
}

export default {
  async fetch(request, env, ctx) {
    const sidecarUrl = (env.MAZETRIX_SIDECAR_URL || "").replace(/\/$/, "");
    if (!sidecarUrl) {
      return fetch(request);
    }

    // P1-8: WAN-realistic default 200ms Fail-Open timeout (Edge -> Origin sidecar RTT).
    const timeoutMs = Number(env.MAZETRIX_TIMEOUT_MS || 200);
    const internalPrefix = normalizePrefix(env.MAZETRIX_INTERNAL_PREFIX || "/__mt");
    const url = new URL(request.url);
    const scheme = url.protocol.replace(":", "") || "https";

    // Security: ONLY trust Cloudflare-computed JA4 from request.cf.botManagement,
    // never an untrusted client-supplied X-JA4-Fingerprint header.
    const ja4 =
      request.cf && request.cf.botManagement && request.cf.botManagement.ja4
        ? request.cf.botManagement.ja4
        : "";

    const clientIP =
      request.headers.get("CF-Connecting-IP") ||
      request.headers.get("True-Client-IP") ||
      "";
    // Security: Always use authoritative Cloudflare edge url.host (NEVER trust client-supplied X-Forwarded-Host).
    const origHost = url.host;

    const inspectHeaders = new Headers({
      "X-Mazetrix-Orig-Method": request.method,
      "X-Mazetrix-Orig-URI": url.pathname + url.search,
      "X-Mazetrix-Orig-Host": origHost,
      "X-Mazetrix-Client-IP": clientIP,
      "X-Mazetrix-Scheme": scheme,
      "X-Mazetrix-User-Agent": request.headers.get("User-Agent") || "",
      "X-Mazetrix-Accept": request.headers.get("Accept") || "",
      "X-Mazetrix-Accept-Lang": request.headers.get("Accept-Language") || "",
      "X-Mazetrix-JA4": ja4,
      "X-Mazetrix-Cookie": request.headers.get("Cookie") || "",
      "X-Mazetrix-Auth": request.headers.get("Authorization") || "",
    });
    if (clientIP) {
      inspectHeaders.set("CF-Connecting-IP", clientIP);
      inspectHeaders.set("X-Mazetrix-Forwarded-For", clientIP);
    }
    inspectHeaders.set("X-Forwarded-Host", origHost);
    inspectHeaders.set("X-Forwarded-Proto", scheme);

    const contentType = request.headers.get("Content-Type");
    if (contentType) {
      inspectHeaders.set("X-Mazetrix-Content-Type", contentType);
    }
    for (const hdrName of FORWARD_CLIENT_HEADERS) {
      const val = request.headers.get(hdrName);
      if (val && !inspectHeaders.has(hdrName)) {
        inspectHeaders.set(hdrName, val);
      }
    }
    if (env.MAZETRIX_CONNECTOR_TOKEN) {
      inspectHeaders.set("X-Mazetrix-Connector-Token", env.MAZETRIX_CONNECTOR_TOKEN);
    }

    // Direct pass-through for Mazetrix PoW (/__mt/pow, pow.js) and Ring-3 beacons (/__mt/b/*)
    // Clone request before forwarding body so fail-open fetch(request) never hits a disturbed stream.
    if (url.pathname.startsWith(internalPrefix)) {
      try {
        const mtBody =
          request.method !== "GET" && request.method !== "HEAD"
            ? request.clone().body
            : undefined;
        const mtRes = await fetch(`${sidecarUrl}/v1/decoy${url.pathname}${url.search}`, {
          method: request.method,
          headers: inspectHeaders,
          body: mtBody,
        });
        return new Response(mtRes.body, {
          status: mtRes.status,
          statusText: mtRes.statusText,
          headers: stripInternalHeaders(mtRes.headers),
        });
      } catch (_) {
        return fetch(request);
      }
    }

    try {
      let bodyBytes = null;
      const sendBody = isInspectableBody(request, url.pathname);
      if (sendBody) {
        bodyBytes = await readBoundedBody(request);
        if (bodyBytes && contentType) {
          inspectHeaders.set("Content-Type", contentType);
        }
      }

      const res = await fetch(`${sidecarUrl}/v1/auth_request`, {
        method: bodyBytes ? "POST" : "GET",
        headers: inspectHeaders,
        body: bodyBytes || undefined,
        signal: AbortSignal.timeout(timeoutMs),
      });

      if (res.status === 401 || res.status === 403) {
        // F01: NEVER silently swallow connector auth failure — log loud ERROR for operators.
        console.error(
          `mazetrix MISCONFIG: sidecar rejected connector auth (HTTP ${res.status}) — verify MAZETRIX_CONNECTOR_TOKEN`
        );
        return fetch(request);
      }

      if (res.status === 418) {
        // Challenge or Deceive -> serve directly from Mazetrix Deception endpoint.
        // Clone request before reading body so fail-open catch -> fetch(request) stays intact.
        const decoyBody =
          request.method !== "GET" && request.method !== "HEAD"
            ? request.clone().body
            : undefined;
        const decoyRes = await fetch(`${sidecarUrl}/v1/decoy${url.pathname}${url.search}`, {
          method: request.method,
          headers: inspectHeaders,
          body: decoyBody,
        });
        // OPSEC defense-in-depth: strip any internal X-Mazetrix-* headers before returning to client
        return new Response(decoyRes.body, {
          status: decoyRes.status,
          statusText: decoyRes.statusText,
          headers: stripInternalHeaders(decoyRes.headers),
        });
      }
    } catch (_) {
      // Hard Fail-Open: timeout or unreachable Mazetrix -> pass through to real origin
    }

    return fetch(request);
  },
};
