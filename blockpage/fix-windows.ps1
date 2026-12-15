# Pi-hole Plus: checks this Windows computer for the home block page and fixes what it can.
#  1. the home certificate is in Windows' trusted list (and Firefox reads that list)
#  2. every network card asks the home server for names, not an outside DNS such as 1.1.1.1 or 8.8.8.8
#  3. no browser sends names straight to an outside "secure DNS" service
# Served by the block page service at /fix.ps1, which puts this server's details in the lines above this file.
& {
$ErrorActionPreference = 'SilentlyContinue'
$he = $Lang -eq 'he'
$dry = [bool]$env:PP_DRY_RUN # for testing: report, change nothing
function T($h, $e) { if ($he) { $h } else { $e } }
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $dry -and -not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { # certificates and network settings need administrator rights
  Write-Host 'Asking for administrator rights...'
  Start-Process powershell -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -Command `"irm '$Self' | iex`""
  return
}
$Host.UI.RawUI.WindowTitle = 'Pi-hole Plus'
Write-Host 'Pi-hole Plus: checking this computer. A window with the results opens at the end.' -ForegroundColor Cyan
$lines = New-Object System.Collections.Generic.List[string]
$script:changed = $false; $script:problem = $false; $script:dnsSaid = $false
function Say($kind, $h, $e) { # kind: ok, fixed, bad, info
  $mark = @{ ok = '✔'; fixed = '🔧'; bad = '✖'; info = '•' }[$kind]
  $lines.Add("$mark " + (T $h $e))
  if ($kind -eq 'fixed') { $script:changed = $true }
  if ($kind -eq 'bad') { $script:problem = $true }
  Write-Host "  $mark $e"
}
$users = Get-ChildItem 'C:\Users' -Directory | Where-Object { $_.Name -notin 'Public', 'Default', 'Default User', 'All Users' }

# ---- 1. the certificate ----
$cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new([Convert]::FromBase64String($CaDer))
if (Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq $cert.Thumbprint) {
  Say ok 'תעודת הבית מותקנת במחשב.' 'The home certificate is installed.'
} else {
  if (-not $dry) { $st = [Security.Cryptography.X509Certificates.X509Store]::new('Root', 'LocalMachine'); $st.Open('ReadWrite'); $st.Add($cert); $st.Close() }
  if ($dry -or (Get-ChildItem Cert:\LocalMachine\Root | Where-Object Thumbprint -eq $cert.Thumbprint)) { Say fixed 'התקנתי את תעודת הבית.' 'Installed the home certificate.' }
  else { Say bad 'לא הצלחתי להתקין את תעודת הבית.' 'Could not install the home certificate.' }
}
# a certificate marked "not trusted" wins over the trusted list
$distrust = Get-ChildItem Cert:\LocalMachine\Disallowed, Cert:\CurrentUser\Disallowed | Where-Object Thumbprint -eq $cert.Thumbprint
if ($distrust) { if (-not $dry) { $distrust | Remove-Item }; Say fixed 'התעודה הייתה מסומנת כלא מהימנה. הסרתי את הסימון.' 'The certificate was marked as not trusted. Removed that mark.' }

# ---- 2. browsers ----
function Set-Policy($key, $name, $value, $type) {
  if ((Get-ItemProperty -Path $key -Name $name).$name -eq $value) { return $false }
  if ($dry) { return $true }
  if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }
  New-ItemProperty -Path $key -Name $name -Value $value -PropertyType $type -Force | Out-Null; return $true
}
# Chrome, Edge and the like: "Use secure DNS" with a chosen provider skips the home server
$chromes = @(
  @{ n = 'Chrome'; d = 'AppData\Local\Google\Chrome\User Data'; p = 'HKLM:\SOFTWARE\Policies\Google\Chrome' },
  @{ n = 'Edge'; d = 'AppData\Local\Microsoft\Edge\User Data'; p = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' },
  @{ n = 'Brave'; d = 'AppData\Local\BraveSoftware\Brave-Browser\User Data'; p = 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave' },
  @{ n = 'Opera'; d = 'AppData\Roaming\Opera Software\Opera Stable'; p = '' },
  @{ n = 'Vivaldi'; d = 'AppData\Local\Vivaldi\User Data'; p = '' })
foreach ($b in $chromes) {
  $secure = $false
  foreach ($u in $users) {
    $f = Join-Path $u.FullName "$($b.d)\Local State"
    if (Test-Path $f) { $j = (Get-Content $f -Raw -Encoding UTF8) | ConvertFrom-Json; if ($j.dns_over_https.mode -eq 'secure') { $secure = $true } }
  }
  if ($b.p -and (Get-ItemProperty -Path $b.p -Name DnsOverHttpsMode).DnsOverHttpsMode -eq 'secure') { $secure = $true }
  if (-not $secure) { continue }
  if ($b.p) { # "automatic" asks the computer's own DNS, which is the home server
    Set-Policy $b.p 'DnsOverHttpsMode' 'automatic' String | Out-Null
    if (-not $dry) { Remove-ItemProperty -Path $b.p -Name DnsOverHttpsTemplates }
    Say fixed "ב-$($b.n) היה מופעל `"DNS מאובטח`" עם ספק חיצוני, והוא עקף את השרת. העברתי אותו למצב אוטומטי." "$($b.n) used `"secure DNS`" with an outside provider, which skips the server. Switched it to automatic."
  } else {
    Say bad "ב-$($b.n) מופעל `"DNS מאובטח`" עם ספק חיצוני. בהגדרות שלו, פרטיות ואבטחה, כבה את `"השתמש ב-DNS מאובטח`"." "$($b.n) uses `"secure DNS`" with an outside provider. Turn off `"Use secure DNS`" in its privacy settings."
  }
}
# Firefox keeps its own certificate list and can have its own DNS over HTTPS
$ff = (Test-Path 'HKLM:\SOFTWARE\Mozilla\Mozilla Firefox') -or (Test-Path "$env:ProgramFiles\Mozilla Firefox\firefox.exe") -or (Test-Path "${env:ProgramFiles(x86)}\Mozilla Firefox\firefox.exe")
if ($ff) {
  if (Set-Policy 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\Certificates' 'ImportEnterpriseRoots' 1 DWord) { Say fixed 'הגדרתי ל-Firefox להשתמש בתעודות של Windows.' 'Set Firefox to use the Windows certificates.' }
  $trr = $false
  foreach ($u in $users) {
    foreach ($p in Get-ChildItem (Join-Path $u.FullName 'AppData\Roaming\Mozilla\Firefox\Profiles') -Directory) {
      if (Select-String -Path (Join-Path $p.FullName 'prefs.js') -Pattern '"network\.trr\.mode",\s*[23]\)' -Quiet) { $trr = $true }
    }
  }
  if ($trr -and (Set-Policy 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS' 'Enabled' 0 DWord)) {
    Say fixed 'ב-Firefox היה מופעל DNS על HTTPS, שעוקף את השרת. כיביתי אותו.' 'Firefox used DNS over HTTPS, which skips the server. Turned it off.'
  }
}

# ---- 3. which DNS each network card uses ----
function Answer($server) { # what a DNS server says for a name that the home server blocks
  (Resolve-DnsName $Test -Server $server -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop | Where-Object IPAddress).IPAddress
}
$seen = @{}
function Good($server) { # $true: it is the home server or goes through it. $false: it answers by itself. $null: no answer.
  if ($seen.ContainsKey($server)) { return $seen[$server] }
  $r = $null
  if ($ServerIps -contains $server) { $r = $true } else { try { $r = [bool](@(Answer $server) | Where-Object { $BlockIps -contains $_ }) } catch { $r = $null } }
  $seen[$server] = $r; return $r
}
$laptop = [bool](Get-CimInstance Win32_Battery)
$homeReach = $false; try { Answer $Server | Out-Null; $homeReach = $true } catch { }
# Over Tailscale, Tailscale's own DNS setting sends the names to the home server; the cards here belong to wherever the computer is now
if ($Remote) { $script:dnsSaid = $true; $cards = @() } else {
$cards = Get-NetIPConfiguration | Where-Object { $_.NetAdapter.Status -eq 'Up' -and ($_.IPv4DefaultGateway -or $_.IPv6DefaultGateway) } }
foreach ($c in $cards) {
  $i = $c.InterfaceIndex; $name = $c.InterfaceAlias -replace '[\u200e\u200f]', ''
  $vpn = $c.NetAdapter.InterfaceDescription -match 'Tailscale|WireGuard|OpenVPN|TAP-|VPN|Wintun|Fortinet|Cisco|Juniper|Pulse|Zscaler|NordLynx|ProtonVPN|Hamachi'
  $guid = $c.NetAdapter.InterfaceGuid
  foreach ($fam in 'IPv4', 'IPv6') {
    $list = @((Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily $fam).ServerAddresses | Where-Object { $_ -notmatch '^fec0:0:0:ffff::[123]$' -and $_ -notmatch '^fe80:' })
    if (-not $list) { continue }
    $bad = @($list | Where-Object { (Good $_) -eq $false })
    if (-not $bad) { continue }
    $script:dnsSaid = $true
    $good = @($list | Where-Object { (Good $_) -eq $true })
    $nsh = if ($fam -eq 'IPv4') { 'ipv4' } else { 'ipv6' }
    $reg = if ($fam -eq 'IPv4') { 'Tcpip' } else { 'Tcpip6' }
    $static = [bool]((Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$reg\Parameters\Interfaces\$guid" -Name NameServer).NameServer)
    $outside = $bad -join ', '
    if ($vpn) { Say bad "החיבור $name (VPN) משתמש ב-DNS משלו ($outside), ולכן אתרים לא נחסמים בזמן שהוא פועל." "The $name connection (VPN) uses its own DNS ($outside), so sites are not blocked while it is on."; continue }
    if ($static -and $good) { # the home server plus an outside "backup": Windows also asks the backup
      $set = $good
    } elseif ($static) { # someone typed an outside DNS: first see what the network itself hands out
      if ($dry) { $auto = @() } else { netsh interface $nsh set dnsservers name=$i source=dhcp | Out-Null; Start-Sleep 3
      $auto = @((Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily $fam).ServerAddresses | Where-Object { $_ -notmatch '^fec0:0:0:ffff::[123]$' }) }
      if ($auto -and -not @($auto | Where-Object { (Good $_) -ne $true })) { Say fixed "בחיבור $name הוגדר ידנית DNS חיצוני ($outside). החזרתי אותו לאוטומטי, ועכשיו הוא עובר דרך השרת." "The $name connection had an outside DNS typed in ($outside). Set it back to automatic, which goes through the server."; continue }
      $set = $null
    } else { $set = $null }
    if (-not $set) { # the network itself hands out an outside DNS (router setting)
      if (-not $homeReach) { Say bad "החיבור $name משתמש ב-DNS חיצוני ($outside), והשרת של הבית לא עונה ממנו." "The $name connection uses an outside DNS ($outside) and the home server doesn't answer from it."; continue }
      $set = if ($fam -eq 'IPv4') { @($Server) } else { @($V6 | Where-Object { (Good $_) -eq $true } | Select-Object -First 1) }
      if (-not $set) { Say bad "החיבור $name מקבל מהנתב DNS חיצוני ל-IPv6 ($outside). כדאי לכבות בנתב את חלוקת ה-DNS של IPv6 או להגדיר בו את השרת." "The router gives $name an outside IPv6 DNS ($outside). Turn that off in the router or set it to the server."; continue }
      if ($laptop) { Say bad "הנתב מחלק DNS חיצוני ($outside) לחיבור $name. זה מחשב נייד, אז לא קבעתי DNS קבוע (מחוץ לבית לא היה אינטרנט). כדאי להגדיר בנתב את $Server כשרת ה-DNS." "The router gives $name an outside DNS ($outside). This is a laptop, so no fixed DNS was set (it would have no internet away from home). Set $Server as the DNS server in the router."; continue }
    }
    if (-not $dry) {
    netsh interface $nsh set dnsservers name=$i source=static address=$($set[0]) register=primary validate=no | Out-Null
    for ($k = 1; $k -lt $set.Count; $k++) { netsh interface $nsh add dnsservers name=$i address=$($set[$k]) index=$($k + 1) validate=no | Out-Null } }
    Say fixed "בחיבור $name הסרתי את ה-DNS החיצוני ($outside). עכשיו הוא שואל רק את השרת ($($set -join ', '))." "Removed the outside DNS ($outside) from $name. It now asks only the server ($($set -join ', '))."
  }
}
if (-not $script:dnsSaid) { Say ok 'כל חיבורי הרשת שואלים את השרת של הבית.' 'Every network connection asks the home server.' }

# ---- 4. check it all together ----
if (-not $dry) { Clear-DnsClientCache }
$dnsOk = $false; try { $dnsOk = [bool](@((Resolve-DnsName $Test -Type A -DnsOnly -NoHostsFile -ErrorAction Stop).IPAddress) | Where-Object { $BlockIps -contains $_ }) } catch { }
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$certOk = $false
foreach ($h in @($Server, $CaHost) | Select-Object -Unique) { # the address itself on the home network, the name over Tailscale
  try { Invoke-WebRequest "https://$h/ca-ok.gif" -UseBasicParsing -TimeoutSec 8 | Out-Null; $certOk = $true; break } catch { }
}
$a = [int]$certOk; $b = [int]$dnsOk
if (-not $dry) { try { Invoke-WebRequest "http://$Via/ca-report?a=$a&b=$b" -UseBasicParsing -TimeoutSec 5 | Out-Null } catch { } }
$lines.Add('')
if ($dnsOk -and $certOk) { $lines.Add((T '✅ הכול עובד: אתרים חסומים יציגו את דף החסימה גם ב-https.' '✅ All good: blocked sites show the block page, on https too.')) }
else {
  if (-not $certOk) { $lines.Add((T '❌ המחשב עדיין לא סומך על תעודת הבית, או שהשרת לא נגיש כרגע.' '❌ The computer still does not trust the home certificate, or the server can''t be reached right now.')) }
  if (-not $dnsOk -and $Remote) { $lines.Add((T '❌ שמות אתרים לא עוברים דרך השרת. באפליקציית Tailscale הפעל את "Use Tailscale DNS settings".' '❌ Site names don''t go through the server. In the Tailscale app, turn on "Use Tailscale DNS settings".')) }
  elseif (-not $dnsOk) { $lines.Add((T '❌ אתר חסום עדיין לא מגיע לשרת. ייתכן שתוכנה אחרת (VPN, אנטי וירוס) מנתבת את ה-DNS.' '❌ A blocked site still doesn''t reach the server. Another program (VPN, antivirus) may be handling DNS.')) }
}
if ($script:changed) { $lines.Add((T 'סגור את כל חלונות הדפדפן ופתח אותם מחדש כדי שהשינויים ייכנסו לתוקף.' 'Close every browser window and open it again so the changes take effect.')) }
Add-Type -AssemblyName System.Windows.Forms
$opt = if ($he) { [Windows.Forms.MessageBoxOptions]::RtlReading -bor [Windows.Forms.MessageBoxOptions]::RightAlign } else { 0 }
$icon = if ($dnsOk -and $certOk) { 'Information' } else { 'Warning' }
if ($dry) { $lines; return }
[Windows.Forms.MessageBox]::Show(($lines -join "`n"), (T 'Pi-hole Plus: בדיקת המחשב' 'Pi-hole Plus: computer check'), 'OK', $icon, 'Button1', $opt) | Out-Null
}
