<?
-- Pi-hole Plus proxy: Pi-hole serves this page only to logged-in users (FTL allows GET only).
-- Request: api?ep=<endpoint>[&m=p&d=<url-encoded JSON>]  + header X-CSRF-TOKEN.
-- Forwards to the local backend (127.0.0.1:8095) with a shared token.
local function fail(msg) mg.write('{"error":"' .. msg .. '"}') end
local h = mg.request_info.http_headers or {}
local sent = h["X-CSRF-TOKEN"] or h["X-Csrf-Token"] or h["x-csrf-token"]
if not sent or sent ~= mg.request_info.csrf_token then return fail("csrf") end
local qs = mg.request_info.query_string or ""
local ep = qs:match("^ep=([a-z_]+)") or qs:match("&ep=([a-z_]+)")
if not ep then return fail("bad endpoint") end
local method = (qs:match("&m=p") and "POST") or "GET"
local lang = (qs:match("&lang=en") and "en") or "he"
local body = qs:match("[&]d=([^&]*)")
body = body and mg.url_decode(body) or "{}"
if #body == 0 then body = "{}" end
local tf = io.open("/etc/pihole-plus/token", "r")
local tok = tf and tf:read("*l") or ""
if tf then tf:close() end
tok = tok:gsub("[^0-9a-f]", "")
math.randomseed(os.time() + math.floor((os.clock() * 1000000) % 1000000))
local fn = "/var/lib/pihole-plus/tmp/req-" .. tostring(math.random(100000000, 999999999)) .. ".json"
local f = io.open(fn, "w")
if not f then return fail("tmp") end
f:write(body)
f:close()
local cmd = "curl -s -m 170 -X POST -H 'Content-Type: application/json' -H 'X-Lang: " .. lang ..
  "' -H 'X-Orig-Method: " .. method ..
  "' -H 'X-Plus-Token: " .. tok .. "' --data-binary @" .. fn .. " http://127.0.0.1:8095/" .. ep
local p = io.popen(cmd)
local out = p and p:read("*a") or ""
if p then p:close() end
os.remove(fn)
if out == "" then return fail("service unavailable") end
mg.write(out)
?>
