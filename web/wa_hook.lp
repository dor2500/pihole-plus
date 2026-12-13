<?
-- Pi-hole Plus: biometric (passkey) login hook. Included from header.lp, so it also runs on the
-- login page, before the user is logged in. It only acts on ?ppwa=begin|finish and answers between
-- <!--PPWA--> markers. The backend verifies the passkey signature before it creates a session.
local qs = mg.request_info.query_string or ""
if qs:find("ppwa=", 1, true) then
  local ep = (qs:find("ppwa=begin", 1, true) and "wa_login_begin") or (qs:find("ppwa=finish", 1, true) and "wa_login_finish")
  if ep then
    local body = qs:match("&d=([^&]*)")
    body = body and mg.url_decode(body) or "{}"
    local lang = (qs:find("&lang=en", 1, true) and "en") or "he"
    local tf = io.open("/etc/pihole-plus/token", "r")
    local tok = tf and tf:read("*l") or ""
    if tf then tf:close() end
    tok = tok:gsub("[^0-9a-f]", "")
    local cip = (mg.request_info.remote_addr or ""):gsub("[^0-9a-fA-F:.]", "")
    local rf = io.open("/dev/urandom", "rb")
    local rnd = rf and rf:read(12) or ""
    if rf then rf:close() end
    local fn = "/var/lib/pihole-plus/tmp/wa-" .. rnd:gsub(".", function(c) return string.format("%02x", c:byte()) end) .. ".json"
    local f = io.open(fn, "w")
    local out = ""
    if f then
      f:write(body)
      f:close()
      local cmd = "curl -s -m 30 -X POST -H 'Content-Type: application/json' -H 'X-Lang: " .. lang ..
        "' -H 'X-Client-IP: " .. cip .. "' -H 'X-Plus-Token: " .. tok .. "' --data-binary @" .. fn .. " http://127.0.0.1:8095/" .. ep
      local p -- see api.lp: starting the command sometimes fails, and nothing has run then
      for i = 1, 40 do
        p = io.popen(cmd)
        if p then break end
        local t = os.clock() + 0.005
        while os.clock() < t do end
      end
      out = p and p:read("*a") or ""
      if p then p:close() end
      os.remove(fn)
    end
    if out == "" then out = '{"error":"service unavailable"}' end
    mg.write("<!--PPWA-->" .. out .. "<!--/PPWA-->")
  end
end
?>
