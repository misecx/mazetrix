// Copyright (c) 2026 PhuongNA (Misoft). All rights reserved.
// Misoft Mazetrix 1.2.0 — Model 1 (Add-on) Nginx njs Fail-Open Thin Bouncer
//
// Guarantees:
//   - F01: Explicit r.error() alert on 401/403 misconfigured connector token (never silent fail-open).
//   - F02: Local ngx.shared.mz_trapped decision cache (TTL 60s) ensures trapped attackers NEVER
//          fail-open to the real application under load, while clean visitors stay 100% Fail-Open.
//   - F05 / P2-7: Safe Body Gate (<=64 KB Content-Length OR <=16 KB chunked JSON/form/text/XML
//          POST/PUT/PATCH only; skips multipart/binary uploads).
//   - F06: Optional 404 Discovery Fallback via @mazetrix_fallback404 without mutating 200 HTML.

const MAX_BODY_BYTES = 65536;
const MAX_CHUNKED_BODY_BYTES = 16384;

function isInspectableContentType(r) {
    const ct = (r.headersIn['Content-Type'] || '').toLowerCase();
    return ct.indexOf('application/json') !== -1 ||
           ct.indexOf('application/x-www-form-urlencoded') !== -1 ||
           ct.indexOf('text/plain') !== -1 ||
           ct.indexOf('application/xml') !== -1 ||
           ct.indexOf('text/xml') !== -1;
}

function getInspectableBody(r) {
    const m = r.method;
    if (m !== 'POST' && m !== 'PUT' && m !== 'PATCH') {
        return null;
    }
    if (!isInspectableContentType(r)) {
        return null;
    }
    const clRaw = r.headersIn['Content-Length'];
    if (clRaw !== undefined && clRaw !== '') {
        const cl = parseInt(clRaw, 10);
        if (!cl || cl <= 0 || cl > MAX_BODY_BYTES) {
            return null;
        }
        return r.requestBuffer || '';
    }
    // P2-7: Handle chunked POST/PUT/PATCH safely when Content-Length is absent (capped at 16 KB).
    const te = (r.headersIn['Transfer-Encoding'] || '').toLowerCase();
    if (te.indexOf('chunked') === -1) {
        return null;
    }
    try {
        const buf = r.requestBuffer;
        if (!buf || buf.length === 0) {
            return null;
        }
        if (buf.length > MAX_CHUNKED_BODY_BYTES) {
            return buf.subarray ? buf.subarray(0, MAX_CHUNKED_BODY_BYTES) : buf.slice(0, MAX_CHUNKED_BODY_BYTES);
        }
        return buf;
    } catch (e) {
        return null;
    }
}

function cacheGet(ip) {
    try {
        if (typeof ngx !== 'undefined' && ngx.shared && ngx.shared.mz_trapped) {
            return ngx.shared.mz_trapped.get(ip);
        }
    } catch (e) {}
    return undefined;
}

function cacheMarkTrapped(ip) {
    try {
        if (typeof ngx !== 'undefined' && ngx.shared && ngx.shared.mz_trapped) {
            ngx.shared.mz_trapped.set(ip, '1', 60000);
        }
    } catch (e) {}
}

// NOTE: When Nginx sits behind a trusted CDN/WAF/ALB, configure set_real_ip_from and
// real_ip_recursive on; in nginx.conf so r.remoteAddress holds the real client IP.
async function inspect(r) {
    const clientIP = r.remoteAddress || '';
    try {
        let res;
        const body = getInspectableBody(r);
        if (body !== null) {
            res = await r.subrequest('/_mazetrix_inspect_body', {
                method: 'POST',
                body: body
            });
        } else {
            res = await r.subrequest('/_mazetrix_inspect', { method: 'GET' });
        }

        if (res.status === 418) {
            if (res.headersOut && res.headersOut['X-Mazetrix-Cache-Trap'] === '1') {
                cacheMarkTrapped(clientIP);
            }
            r.internalRedirect('@mazetrix_handle');
            return;
        }
        if (res.status === 401 || res.status === 403) {
            // F01: NEVER silently swallow connector auth failure — log loud ERROR for operators.
            r.error('mazetrix MISCONFIG: sidecar rejected connector auth (HTTP ' + res.status + ') — verify X-Mazetrix-Connector-Token');
            r.internalRedirect('@real_upstream');
            return;
        }
        if (res.status >= 500) {
            if (cacheGet(clientIP)) {
                // F02: Known-trapped attacker stays trapped under load instead of leaking to real app.
                r.headersOut['Content-Type'] = 'application/json';
                r.headersOut['Retry-After'] = '20';
                r.headersOut['Cache-Control'] = 'private, no-store';
                r.headersOut['CDN-Cache-Control'] = 'no-store';
                r.return(429, '{"error":"rate_limited","retry_after":20}\n');
                return;
            }
            r.warn('mazetrix fail-open triggered: sidecar status=' + res.status);
        }
        r.internalRedirect('@real_upstream');
    } catch (e) {
        if (cacheGet(clientIP)) {
            r.headersOut['Content-Type'] = 'application/json';
            r.headersOut['Retry-After'] = '20';
            r.headersOut['Cache-Control'] = 'private, no-store';
            r.headersOut['CDN-Cache-Control'] = 'no-store';
            r.return(429, '{"error":"rate_limited","retry_after":20}\n');
            return;
        }
        r.warn('mazetrix fail-open exception: ' + e);
        r.internalRedirect('@real_upstream');
    }
}

export default { inspect };
