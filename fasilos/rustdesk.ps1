$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
$jobStart = Get-Date; $step = 'start'; $pw = ''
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
$outDir = Join-Path ([Environment]::GetFolderPath('CommonDesktopDirectory')) 'FasilOS Output'
$saved = @{}; $script:total = 0
function Retry($f) { for ($i = 1; ; $i++) { try { return & $f } catch { if ($i -ge 3) { throw }; Start-Sleep 5 } } }
# only changed files (size + time); nothing changed = no request at all
function Save-Output {
  $done = @(); $skip = @(); $mark = @{}
  foreach ($f in @(Get-ChildItem -LiteralPath $outDir -Recurse -File -ErrorAction SilentlyContinue | Sort-Object FullName)) {
    $rel = $f.FullName.Substring($outDir.Length + 1).Replace('\', '/'); $sig = "$($f.Length)|$($f.LastWriteTimeUtc.Ticks)"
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
# RustDesk is a GUI program: only a redirected process reliably returns its text and exit code (calling it with & does not wait).
function Invoke-RD([string[]]$Arguments, [int]$Seconds = 25) {
  $p = New-Object System.Diagnostics.ProcessStartInfo; $p.FileName = $script:rd; $p.UseShellExecute = $false; $p.CreateNoWindow = $true
  $p.RedirectStandardOutput = $true; $p.RedirectStandardError = $true
  foreach ($a in $Arguments) { [void]$p.ArgumentList.Add($a) }
  $pr = New-Object System.Diagnostics.Process; $pr.StartInfo = $p
  try {
    if (-not $pr.Start()) { throw 'RustDesk did not start.' }
    $o = $pr.StandardOutput.ReadToEndAsync(); $e = $pr.StandardError.ReadToEndAsync()
    if (-not $pr.WaitForExit($Seconds * 1000)) { $pr.Kill($true); $pr.WaitForExit(); throw "RustDesk command timed out after $Seconds s." }
    return ($o.GetAwaiter().GetResult() + $e.GetAwaiter().GetResult()).Trim()
  } finally { $pr.Dispose() }
}
function Wait-Worker([int]$Tries = 20) {
  for ($i = 0; $i -lt $Tries; $i++) {
    $w = Get-CimInstance Win32_Process -Filter "Name='rustdesk.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match '(^|\s)--server(\s|$)' }
    if ($w) { return $true }; Start-Sleep 3
  }
  return $false
}
try {
  $step = 'contacting FasilOS'
  $c = Call @{ op = 'hello'; run = $env:GITHUB_RUN_ID }
  if ($c.stop) { exit 0 }
  $pw = [string]$c.password; Write-Host "::add-mask::$pw"
  $step = 'downloading RustDesk'; Write-Host $step
  $setup = Join-Path $env:TEMP 'rustdesk-setup.exe'
  Retry { Invoke-WebRequest 'https://github.com/rustdesk/rustdesk/releases/download/1.5.1/rustdesk-1.5.1-x86_64.exe' -OutFile $setup -UseBasicParsing }
  if ((Get-Item $setup).Length -lt 10000000) { throw 'the RustDesk download is incomplete' }
  $step = 'installing RustDesk'; Write-Host $step
  Start-Process $setup -ArgumentList '--silent-install' | Out-Null
  $script:rd = Join-Path $env:ProgramFiles 'RustDesk\rustdesk.exe'
  for ($i = 0; $i -lt 48 -and -not ((Test-Path $script:rd) -and (Get-Service RustDesk -ErrorAction SilentlyContinue)); $i++) { Start-Sleep 5 }
  if (-not (Test-Path $script:rd)) { throw 'the RustDesk program did not appear after the install' }
  if (-not (Get-Service RustDesk -ErrorAction SilentlyContinue)) { Start-Process $script:rd -ArgumentList '--install-service' | Out-Null; Start-Sleep 15 }
  if (-not (Get-Service RustDesk -ErrorAction SilentlyContinue)) { throw 'the RustDesk service did not appear' }
  $step = 'starting the RustDesk service'; Write-Host $step
  if ((Get-Service RustDesk).Status -ne 'Running') { Start-Service RustDesk }
  if (-not (Wait-Worker 25)) { throw 'the RustDesk service is running but its worker did not start' }
  # same ID as last time: put the saved settings back (only if we have them; a failure here just gives a new ID)
  $cfg = Join-Path $env:WINDIR 'ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config'
  if ($c.files) {
    try {
      Stop-Service RustDesk -Force; Get-Process rustdesk -ErrorAction SilentlyContinue | Stop-Process -Force; Start-Sleep 2
      New-Item -ItemType Directory -Force $cfg | Out-Null
      foreach ($p in $c.files.PSObject.Properties) { if ($p.Name -in 'RustDesk.toml', 'RustDesk2.toml') { [IO.File]::WriteAllBytes((Join-Path $cfg $p.Name), [Convert]::FromBase64String($p.Value)) } }
      Start-Service RustDesk
      if (-not (Wait-Worker 25)) { throw 'worker missing after restore' }
    } catch { Write-Host 'the old ID could not be restored, a new ID is used'; if ((Get-Service RustDesk).Status -ne 'Running') { Start-Service RustDesk }; [void](Wait-Worker 25) }
  }
  $step = 'setting the password'; Write-Host $step
  $ok = $false
  for ($t = 1; $t -le 4 -and -not $ok; $t++) {
    try {
      if ((Get-Service RustDesk).Status -ne 'Running') { Start-Service RustDesk }
      if (-not (Wait-Worker 10)) { throw 'no worker' }
      foreach ($kv in @(@('stop-service', 'N'), @('approve-mode', 'password'), @('verification-method', 'use-permanent-password'))) { [void](Invoke-RD @('--option', $kv[0], $kv[1])); Start-Sleep -Milliseconds 400 }
      $res = Invoke-RD @('--password', $pw)
      if ($res -match '(?im)^Done!?\s*$') { $ok = $true } else { throw 'RustDesk did not confirm the password' }
    } catch { Write-Host "password attempt $t failed: $($_.Exception.Message.Replace($pw, '***'))"; Start-Sleep 6 }
  }
  if (-not $ok) { throw 'RustDesk did not accept the password' }
  $step = 'reading the ID'; Write-Host $step
  $id = ''
  for ($i = 0; $i -lt 25 -and $id -notmatch '^\d{6,}$'; $i++) { try { $id = (Invoke-RD @('--get-id') 15) -replace '\s', '' } catch { $id = '' }; if ($id -notmatch '^\d{6,}$') { Start-Sleep 3 } }
  if ($id -notmatch '^\d{6,}$') { throw 'RustDesk gave no ID' }
  $step = 'preparing the desktop'
  powercfg /change standby-timeout-ac 0; powercfg /change monitor-timeout-ac 0; powercfg /change hibernate-timeout-ac 0
  New-Item -ItemType Directory -Force $outDir | Out-Null; icacls $outDir /grant 'Everyone:(OI)(CI)M' | Out-Null
  $files = @{}; foreach ($n in 'RustDesk.toml', 'RustDesk2.toml') { $f = Join-Path $cfg $n; if (Test-Path $f) { $files[$n] = [Convert]::ToBase64String([IO.File]::ReadAllBytes($f)) } }
  # end = chosen length from job start, never above 5 h 58 min (GitHub ends a job at 6 h)
  $end = $jobStart.AddMinutes([Math]::Min([int]$c.mins, 358))
  $step = 'reporting ready'
  $r = Call @{ op = 'ready'; id = $id; files = $files; left = [int]($end - (Get-Date)).TotalSeconds }
  if ($r.stop) { exit 0 }
  $step = 'running'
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
  Write-Host "failed while $step : $m"
  try { Call @{ op = 'bye'; error = "While $step : $m" } | Out-Null } catch {}
  exit 1
}
