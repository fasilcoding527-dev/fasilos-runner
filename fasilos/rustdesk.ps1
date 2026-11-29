$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
$jobStart = Get-Date
$url = $env:FASIL_URL.TrimEnd('/'); $sid = $env:FASIL_SID
$h = New-Object System.Security.Cryptography.HMACSHA256 (,[Text.Encoding]::UTF8.GetBytes($env:FASIL_KEY))
$tok = -join ($h.ComputeHash([Text.Encoding]::UTF8.GetBytes($sid)) | ForEach-Object { $_.ToString('x2') })
$env:FASIL_KEY = $null
function Call($body) {
  $body.sid = $sid
  for ($i = 1; ; $i++) {
    try { return Invoke-RestMethod -Method Post -Uri "$url/agent/rd" -Headers @{ Authorization = "Bearer $tok" } -ContentType 'application/json' -Body ($body | ConvertTo-Json -Depth 5) -TimeoutSec 60 }
    catch { if ($i -ge 3) { throw }; Start-Sleep 5 }
  }
}
$out = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'FasilOS Output'
$saved = @{}; $script:total = 0
function Retry($f) { for ($i = 1; ; $i++) { try { return & $f } catch { if ($i -ge 3) { throw }; Start-Sleep 5 } } }
# only changed files (size + time); nothing changed = no request at all
function Save-Output {
  $done = @(); $skip = @(); $mark = @{}
  foreach ($f in @(Get-ChildItem -LiteralPath $out -Recurse -File -ErrorAction SilentlyContinue | Sort-Object FullName)) {
    $rel = $f.FullName.Substring($out.Length + 1).Replace('\', '/'); $sig = "$($f.Length)|$($f.LastWriteTimeUtc.Ticks)"
    if ($saved[$rel] -eq $sig) { continue }
    if ($f.Length -gt 99000000 -or $script:total + $f.Length -gt 500000000 -or $saved.Count + $done.Count -ge 500) { $skip += $rel; $mark[$rel] = $sig; continue }
    try {
      $r = Retry { $a = @{ Method = 'Post'; Uri = "$url/agent/out?sid=$sid"; Headers = @{ Authorization = "Bearer $tok" }; ContentType = 'application/octet-stream'; TimeoutSec = 600 }
        if ($f.Length) { $a.InFile = $f.FullName } else { $a.Body = [byte[]]@() }; Invoke-RestMethod @a }
      $done += @{ path = $rel; sha = $r.sha }; $mark[$rel] = $sig; $script:total += $f.Length
    } catch { Write-Host 'one file could not be uploaded, it is tried again at the next save' }
  }
  if (-not $done.Count -and -not $skip.Count) { return }
  $body = [Text.Encoding]::UTF8.GetBytes((@{ files = @($done); skipped = @($skip) } | ConvertTo-Json -Depth 5))
  Retry { Invoke-RestMethod -Method Post -Uri "$url/agent/commit?sid=$sid" -Headers @{ Authorization = "Bearer $tok" } -ContentType 'application/json' -Body $body -TimeoutSec 120 } | Out-Null
  foreach ($k in $mark.Keys) { $saved[$k] = $mark[$k] }
  Write-Host "saved $($done.Count) file(s)"
}
function Try-Save { try { Save-Output } catch { Write-Host 'save failed, trying again later' } }
function Get-Order {
  try { $o = Invoke-RestMethod -Uri "https://api.github.com/repos/$($env:GITHUB_REPOSITORY)/contents/fasilos/rd-cmd.json?ref=$($env:GITHUB_REF_NAME)" -Headers @{ Authorization = "Bearer $($env:GH_TOKEN)"; Accept = 'application/vnd.github.raw+json' } -TimeoutSec 30
    if ($o -is [string]) { $o = $o | ConvertFrom-Json }; if ($o.sid -eq $sid) { return $o } } catch {}
}
try {
  $c = Call @{ op = 'hello'; run = $env:GITHUB_RUN_ID }
  if ($c.stop) { exit 0 }
  $pw = [string]$c.password; Write-Host "::add-mask::$pw"
  Write-Host 'Installing RustDesk'
  Invoke-WebRequest 'https://github.com/rustdesk/rustdesk/releases/download/1.5.3/rustdesk-1.5.3-x86_64.exe' -OutFile "$env:TEMP\rustdesk.exe"
  Start-Process "$env:TEMP\rustdesk.exe" '--silent-install'
  $exe = "$env:ProgramFiles\RustDesk\rustdesk.exe"
  for ($i = 0; $i -lt 60 -and -not (Test-Path $exe); $i++) { Start-Sleep 2 }
  if (-not (Test-Path $exe)) { throw 'RustDesk did not install' }
  Start-Sleep 10
  if (-not (Get-Service RustDesk -ErrorAction SilentlyContinue)) { Start-Process $exe '--install-service'; Start-Sleep 15 }
  $cfg = 'C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config'
  if ($c.files) {
    Stop-Service RustDesk -Force; Get-Process rustdesk -ErrorAction SilentlyContinue | Stop-Process -Force
    New-Item -ItemType Directory -Force $cfg | Out-Null
    foreach ($p in $c.files.PSObject.Properties) { if ($p.Name -in 'RustDesk.toml', 'RustDesk2.toml') { [IO.File]::WriteAllBytes("$cfg\$($p.Name)", [Convert]::FromBase64String($p.Value)) } }
  }
  Start-Service RustDesk; Start-Sleep 8
  $out = (& $exe --password $pw | Out-String)
  if ($out -notmatch 'Done') { throw 'RustDesk did not accept the password' }
  $id = ''
  for ($i = 0; $i -lt 20 -and $id -notmatch '^\d{6,}$'; $i++) { $id = (& $exe --get-id | Out-String).Trim(); Start-Sleep 3 }
  if ($id -notmatch '^\d{6,}$') { throw 'RustDesk gave no ID' }
  powercfg /change standby-timeout-ac 0; powercfg /change monitor-timeout-ac 0; powercfg /change hibernate-timeout-ac 0
  Set-ItemProperty 'HKCU:\Control Panel\Desktop' ScreenSaveActive '0'
  New-Item -ItemType Directory -Force $out | Out-Null; icacls $out /grant 'Everyone:(OI)(CI)M' | Out-Null
  $files = @{}; foreach ($n in 'RustDesk.toml', 'RustDesk2.toml') { if (Test-Path "$cfg\$n") { $files[$n] = [Convert]::ToBase64String([IO.File]::ReadAllBytes("$cfg\$n")) } }
  # end = chosen length from job start, never above 5 h 50 min
  $end = $jobStart.AddMinutes([Math]::Min([int]$c.mins, 350))
  $r = Call @{ op = 'ready'; id = $id; files = $files; left = [int]($end - (Get-Date)).TotalSeconds }
  if ($r.stop) { exit 0 }
  $auto = [bool]$c.auto; $every = [int]$c.every; $saveNo = 0; $last = Get-Date; $n = 0
  while ((Get-Date) -lt $end) {
    if ($n++ % 2 -eq 0) { Write-Host ("running, {0} min left" -f [int]($end - (Get-Date)).TotalMinutes) }
    Start-Sleep 30
    $o = Get-Order
    if ($o) {
      $auto = [bool]$o.auto; $every = [int]$o.every
      if ($o.stop) { break }
      if ([int]$o.save -gt $saveNo) { $saveNo = [int]$o.save; Try-Save; $last = Get-Date }
    }
    if ($auto -and $every -ge 15 -and ((Get-Date) - $last).TotalMinutes -ge $every) { Try-Save; $last = Get-Date }
  }
  Try-Save
  Call @{ op = 'bye' } | Out-Null
} catch {
  $m = "$($_.Exception.Message)"; if ($pw) { $m = $m.Replace($pw, '***') }
  Write-Host "failed: $m"
  try { Call @{ op = 'bye'; error = $m } | Out-Null } catch {}
  exit 1
}
