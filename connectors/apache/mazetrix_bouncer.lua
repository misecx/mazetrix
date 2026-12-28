-- Copyright (c) 2026 PhuongNA (@misecx). Licensed under GNU AGPL-3.0.
-- Mazetrix — Model 1 (Add-on) Apache HTTP Server mod_lua Thin Bouncer (Fail-Open <= 10ms)
--
-- Features:
--   - Hard Fail-Open (default 10ms timeout): any sidecar outage lets Apache serve real app untouched.
--   - P1-8 Fix: Reads r.subprocess_env["MAZETRIX_*"] FIRST (Apache SetEnv) before falling back to os.getenv().
--   - P1-5 Fix: Forwards enterprise WAF client-IP, routing, and JA4 headers for sidecar trusted_proxies evaluation.
--   - P2-2 Fix: Honors X-Forwarded-Proto / Front-End-Https / X-Forwarded-Ssl / CF-Visitor behind trusted proxies.
--   - Direct /__mt/ delegation for PoW escape (POST /__mt/pow), pow.js, and Ring-3 /__mt/b/* beacons.
--   - Anti-XFF-spoofing: chains direct peer IP (r.useragent_ip) as rightmost X-Mazetrix-Forwarded-For hop.

local socket = require("socket")

local DEFAULT_SIDECAR_HOST = os.getenv("MAZETRIX_SIDECAR_HOST") or "127.0.0.1"
local DEFAULT_SIDECAR_PORT = tonumber(os.getenv("MAZETRIX_SIDECAR_PORT")) or 9081
local DEFAULT_CONNECTOR_TOKEN = os.getenv("MAZETRIX_CONNECTOR_TOKEN") or ""
local DEFAULT_TIMEOUT_MS = tonumber(os.getenv("MAZETRIX_TIMEOUT_MS")) or 10
local DEFAULT_INTERNAL_PREFIX = os.getenv("MAZETRIX_INTERNAL_PREFIX") or "/__mt"
local DEFAULT_TRUST_JA4 = os.getenv("MAZETRIX_TRUST_JA4") or ""
local DEFAULT_TRUSTED_PROXIES = os.getenv("MAZETRIX_TRUSTED_PROXIES") or "127.0.0.1/32,::1/128"

local FORWARD_CLIENT_HEADERS = {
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
    -- Enterprise WAF / CDN client-IP, routing, and JA4 headers
    "Incap-Client-IP",
    "CF-Connecting-IP",
    "True-Client-IP",
    "X-Client-IP",
    "X-Real-IP",
    "CloudFront-Viewer-Address",
    "Forwarded",
    "X-Forwarded-Host",
    "X-Forwarded-Prefix",
    "X-JA4-Fingerprint",
    "X-Forwarded-Proto",
    "CloudFront-Forwarded-Proto",
    "CF-Visitor",
    "Front-End-Https",
    "X-Forwarded-Ssl",
}

local function clean(val)
    if not val then return "" end
    return tostring(val):gsub("[\r\n]", "")
end

-- P1-8: Prefer Apache per-request SetEnvIf/SetEnv (r.subprocess_env) before OS process environment.
-- Defensively strip accidental surrounding quotes from `SetEnvIf Request_URI "^" KEY="val"` syntax.
local function strip_surrounding_quotes(s)
    if type(s) == "string" and #s >= 2 then
        local first, last = s:sub(1, 1), s:sub(-1)
        if (first == '"' and last == '"') or (first == "'" and last == "'") then
            return s:sub(2, -2)
        end
    end
    return s
end

local function read_env(r, name, fallback)
    if r and r.subprocess_env then
        local v = r.subprocess_env[name]
        if v and v ~= "" then
            return strip_surrounding_quotes(v)
        end
    end
    local env_v = os.getenv(name)
    if env_v and env_v ~= "" then
        return strip_surrounding_quotes(env_v)
    end
    return fallback
end

local function normalize_prefix(p)
    if not p or p == "" then
        return "/__mt/"
    end
    if p:sub(1, 1) ~= "/" then
        p = "/" .. p
    end
    if p:sub(-1) ~= "/" then
        p = p .. "/"
    end
    return p
end

local function is_truthy(val)
    if not val then return false end
    local lv = tostring(val):lower()
    return lv == "1" or lv == "true" or lv == "yes" or lv == "on"
end

local function parse_ipv4(ip)
    local a, b, c, d = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    if a > 255 or b > 255 or c > 255 or d > 255 then return nil end
    return ((a * 256 + b) * 256 + c) * 256 + d
end

local function ipv4_in_cidr(ip_num, cidr_ip_num, bits)
    if bits <= 0 then return true end
    if bits >= 32 then return ip_num == cidr_ip_num end
    local step = 2 ^ (32 - bits)
    return math.floor(ip_num / step) == math.floor(cidr_ip_num / step)
end

local function is_trusted_proxy(peer_ip, trusted_csv)
    if not peer_ip or peer_ip == "" or not trusted_csv or trusted_csv == "" then
        return false
    end
    local peer_v4 = parse_ipv4(peer_ip)
    for entry in trusted_csv:gmatch("[^,%s]+") do
        local net, bits_str = entry:match("^([^/]+)/(%d+)$")
        if net and bits_str then
            local bits = tonumber(bits_str)
            local net_v4 = parse_ipv4(net)
            if peer_v4 and net_v4 and bits and bits >= 0 and bits <= 32 then
                if ipv4_in_cidr(peer_v4, net_v4, bits) then
                    return true
                end
            elseif bits == 128 and peer_ip:lower() == net:lower() then
                return true
            end
        else
            if peer_ip:lower() == entry:lower() then
                return true
            end
        end
    end
    return false
end

-- P2-2: Honor X-Forwarded-Proto and common WAF/LB TLS offload headers when peer is a trusted proxy.
local function resolve_scheme(r, peer_ip, trusted_csv)
    if r.is_https then
        return "https"
    end
    if not is_trusted_proxy(peer_ip, trusted_csv) then
        return "http"
    end
    local xfp = clean(r.headers_in["X-Forwarded-Proto"])
    if xfp ~= "" then
        -- Evaluate the rightmost non-empty hop (closest trusted proxy), matching gateway.go.
        local last = nil
        for part in xfp:gmatch("[^,]+") do
            local trimmed = part:match("^%s*(.-)%s*$")
            if trimmed ~= "" then
                last = trimmed
            end
        end
        if last then
            local ll = last:lower()
            if ll == "https" or ll == "http" then
                return ll
            end
        end
    end
    local cfp = clean(r.headers_in["CloudFront-Forwarded-Proto"]):lower()
    if cfp == "https" then
        return "https"
    end
    if clean(r.headers_in["Front-End-Https"]):lower() == "on" then
        return "https"
    end
    if clean(r.headers_in["X-Forwarded-Ssl"]):lower() == "on" then
        return "https"
    end
    local cfv = clean(r.headers_in["CF-Visitor"]):lower()
    if cfv:find('"https"', 1, true) then
        return "https"
    end
    local fwd = clean(r.headers_in["Forwarded"]):lower()
    if fwd:find("proto=https", 1, true) then
        return "https"
    end
    return "http"
end

local function attach_proxy_headers(r, orig_uri, peer_ip, chained_xff, scheme, token, trust_ja4)
    r.headers_in["X-Mazetrix-Orig-Method"] = clean(r.method or "GET")
    r.headers_in["X-Mazetrix-Orig-URI"] = orig_uri
    r.headers_in["X-Mazetrix-Orig-Host"] = clean(r.headers_in["Host"])
    r.headers_in["X-Mazetrix-Client-IP"] = peer_ip
    r.headers_in["X-Mazetrix-Forwarded-For"] = chained_xff
    r.headers_in["X-Mazetrix-Scheme"] = scheme
    r.headers_in["X-Mazetrix-User-Agent"] = clean(r.headers_in["User-Agent"])
    r.headers_in["X-Mazetrix-Accept"] = clean(r.headers_in["Accept"])
    r.headers_in["X-Mazetrix-Accept-Lang"] = clean(r.headers_in["Accept-Language"])
    if r.headers_in["Content-Type"] then
        r.headers_in["X-Mazetrix-Content-Type"] = clean(r.headers_in["Content-Type"])
    end
    if r.headers_in["Cookie"] then
        r.headers_in["X-Mazetrix-Cookie"] = clean(r.headers_in["Cookie"])
    end
    if r.headers_in["Authorization"] then
        r.headers_in["X-Mazetrix-Auth"] = clean(r.headers_in["Authorization"])
    end
    if trust_ja4 and r.headers_in["X-JA4-Fingerprint"] then
        r.headers_in["X-Mazetrix-JA4"] = clean(r.headers_in["X-JA4-Fingerprint"])
    end
    if token ~= "" then
        r.headers_in["X-Mazetrix-Connector-Token"] = clean(token)
    end
end

function mazetrix_inspect(r)
    local sidecar_host = read_env(r, "MAZETRIX_SIDECAR_HOST", DEFAULT_SIDECAR_HOST)
    local sidecar_port = tonumber(read_env(r, "MAZETRIX_SIDECAR_PORT", tostring(DEFAULT_SIDECAR_PORT))) or 9081
    local connector_token = read_env(r, "MAZETRIX_CONNECTOR_TOKEN", DEFAULT_CONNECTOR_TOKEN)
    local timeout_sec = (tonumber(read_env(r, "MAZETRIX_TIMEOUT_MS", tostring(DEFAULT_TIMEOUT_MS))) or 10) / 1000.0
    local internal_prefix = normalize_prefix(read_env(r, "MAZETRIX_INTERNAL_PREFIX", DEFAULT_INTERNAL_PREFIX))
    local trust_ja4 = is_truthy(read_env(r, "MAZETRIX_TRUST_JA4", DEFAULT_TRUST_JA4))
    local trusted_proxies = read_env(r, "MAZETRIX_TRUSTED_PROXIES", DEFAULT_TRUSTED_PROXIES)

    local peer_ip = clean(r.useragent_ip)
    local incoming_xff = clean(r.headers_in["X-Forwarded-For"])
    local chained_xff = peer_ip
    if incoming_xff ~= "" and peer_ip ~= "" then
        chained_xff = incoming_xff .. ", " .. peer_ip
    elseif incoming_xff ~= "" then
        chained_xff = incoming_xff
    end

    local orig_uri = clean(r.unparsed_uri or r.uri or "/")
    local scheme = resolve_scheme(r, peer_ip, trusted_proxies)

    -- Route internal PoW verification (POST /__mt/pow), pow.js, and Ring-3 /__mt/b/* beacons
    -- directly to local Mazetrix sidecar with full headers & POST body preserved.
    if orig_uri:sub(1, #internal_prefix) == internal_prefix then
        attach_proxy_headers(r, orig_uri, peer_ip, chained_xff, scheme, connector_token, trust_ja4)
        r.proxyreq = apache2.PROXYREQ_REVERSE or 2
        r.handler = "proxy-server"
        r.filename = "proxy:http://" .. sidecar_host .. ":" .. sidecar_port .. "/v1/decoy" .. orig_uri
        return apache2.OK
    end

    local tcp = socket.tcp()
    tcp:settimeout(timeout_sec)
    local ok = tcp:connect(sidecar_host, sidecar_port)
    if not ok then
        -- Hard Fail-Open: sidecar unavailable -> let Apache serve real app
        return apache2.DECLINED
    end

    local lines = {
        "GET /v1/auth_request HTTP/1.1",
        "Host: 127.0.0.1",
        "Connection: close",
        "X-Mazetrix-Orig-Method: " .. clean(r.method or "GET"),
        "X-Mazetrix-Orig-URI: " .. orig_uri,
        "X-Mazetrix-Orig-Host: " .. clean(r.headers_in["Host"]),
        "X-Mazetrix-Client-IP: " .. peer_ip,
        "X-Mazetrix-Forwarded-For: " .. chained_xff,
        "X-Mazetrix-Scheme: " .. scheme,
        "X-Mazetrix-User-Agent: " .. clean(r.headers_in["User-Agent"]),
        "X-Mazetrix-Accept: " .. clean(r.headers_in["Accept"]),
        "X-Mazetrix-Accept-Lang: " .. clean(r.headers_in["Accept-Language"]),
        "X-Mazetrix-Cookie: " .. clean(r.headers_in["Cookie"]),
        "X-Mazetrix-Auth: " .. clean(r.headers_in["Authorization"]),
    }
    if r.headers_in["Content-Type"] then
        lines[#lines + 1] = "X-Mazetrix-Content-Type: " .. clean(r.headers_in["Content-Type"])
    end
    for _, hdr_name in ipairs(FORWARD_CLIENT_HEADERS) do
        local val = clean(r.headers_in[hdr_name])
        if val ~= "" then
            lines[#lines + 1] = hdr_name .. ": " .. val
        end
    end
    if trust_ja4 and r.headers_in["X-JA4-Fingerprint"] then
        lines[#lines + 1] = "X-Mazetrix-JA4: " .. clean(r.headers_in["X-JA4-Fingerprint"])
    end
    if connector_token ~= "" then
        lines[#lines + 1] = "X-Mazetrix-Connector-Token: " .. clean(connector_token)
    end
    lines[#lines + 1] = ""
    lines[#lines + 1] = ""

    tcp:send(table.concat(lines, "\r\n"))
    local status_line = tcp:receive("*l")
    tcp:close()

    if status_line and (status_line:find(" 401 ") or status_line:find(" 403 ")) then
        r:err("mazetrix MISCONFIG: sidecar rejected connector auth (" .. status_line .. ") — check MAZETRIX_CONNECTOR_TOKEN")
        return apache2.DECLINED
    end
    if not status_line or not status_line:find(" 418 ") then
        -- 200 Allow or timeout/5xx -> Fail-Open
        return apache2.DECLINED
    end

    -- Forward verified peer metadata and connector token to local Mazetrix deception handler
    attach_proxy_headers(r, orig_uri, peer_ip, chained_xff, scheme, connector_token, trust_ja4)
    r.proxyreq = apache2.PROXYREQ_REVERSE or 2
    r.handler = "proxy-server"
    r.filename = "proxy:http://" .. sidecar_host .. ":" .. sidecar_port .. "/v1/decoy" .. orig_uri
    return apache2.OK
end
