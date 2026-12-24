<?
-- Pi-hole Plus proxy: Pi-hole serves this page only to logged-in users (FTL allows GET only).
-- Request: api?ep=<endpoint>[&m=p&d=<url-encoded JSON>][&a=1]  + header X-CSRF-TOKEN.
-- a=1: anything slow is answered with a job number and fetched later. FTL holds a lock while this page runs that its own
-- /api needs, so a page waiting for a backend that waits for /api would stall the whole web interface.
-- Forwards to the local backend (127.0.0.1:8095) with a shared token.
local function fail(msg) mg.write('{"error":"' .. msg .. '"}') end
local h = mg.request_info.http_headers or {}
local sent = h["X-CSRF-TOKEN"] or h["X-Csrf-Token"] or h["x-csrf-token"]
-- (a Pi-hole without a password has no token; a page of another site still can't send this header)
local token = mg.request_info.csrf_token or ""
if not sent or (token ~= "" and sent ~= token) then return fail("csrf") end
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
-- a name no other request has: with a clock-seeded random two simultaneous requests got the same file
local rf = io.open("/dev/urandom", "rb")
local rnd = rf and rf:read(12)
if rf then rf:close() end
if not rnd then return fail("tmp") end
local fn = "/var/lib/pihole-plus/tmp/req-" .. rnd:gsub(".", function(c) return string.format("%02x", c:byte()) end) .. ".json"
local f = io.open(fn, "w")
if not f then return fail("tmp") end
f:write(body)
f:close()
-- who is asking, for "opened from a new device". Behind the block page service or Tailscale the address is in a header, which only
-- counts when the request came from this computer. Nothing that could end the quotes of the command gets through.
local cip = mg.request_info.remote_addr or ""
if cip == "127.0.0.1" or cip == "::1" then cip = (h["X-Forwarded-For"] or h["x-forwarded-for"] or cip):match("([^,%s]+)%s*$") or cip end
cip = cip:gsub("[^0-9a-fA-F:.]", ""):sub(1, 60)
local ua = (h["User-Agent"] or h["user-agent"] or ""):gsub("[^%w ./;:()_,-]", ""):sub(1, 300)
local cmd = "curl -s -m 170 -X POST -H 'Content-Type: application/json' -H 'X-Lang: " .. lang ..
  "' -H 'X-Orig-Method: " .. method ..
  "' -H 'X-Async: " .. ((qs:match("&a=1") and "1") or "0") ..
  "' -H 'X-Client-IP: " .. cip .. "' -H 'X-Client-UA: " .. ua ..
  "' -H 'X-Plus-Token: " .. tok .. "' --data-binary @" .. fn .. " http://127.0.0.1:8095/" .. ep
-- with several requests at once FTL sometimes fails to start the command; nothing has run then, so it is safe to try again
local p
for i = 1, 40 do
  p = io.popen(cmd)
  if p then break end
  local t = os.clock() + 0.005
  while os.clock() < t do end
end
local out = p and p:read("*a") or ""
if p then p:close() end
os.remove(fn)
if out == "" then return fail("service unavailable") end
mg.write(out)
?>
