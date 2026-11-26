param([Parameter(Mandatory=$true)][string]$Key)
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$site = 'https://netmon-pro.vercel.app'
$d = 'C:\ProgramData\NetMonProbe'
New-Item -ItemType Directory -Force $d | Out-Null
$cfg = '{"supabase_url":"https://umksjkamcwkazkcmqlll.supabase.co","supabase_anon_key":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6InVta3Nqa2FtY3drYXprY21xbGxsIiwicm9sZSI6ImFub24iLCJpYXQiOjE3OTU2MTQ1MDAsImV4cCI6MjExMTE5MDUwMH0.KyMS0Mh5axh-_z-KV7Cf-ZQXO1Ed14y1KGkt9cljhnM","probe_key":"' + $Key + '"}'
[IO.File]::WriteAllText("$d\config.json", $cfg)
Invoke-WebRequest "$site/probe/netmon_probe.py" -OutFile "$d\netmon_probe.py" -UseBasicParsing
$py = $null
$c = Get-Command python -ErrorAction SilentlyContinue
if ($c -and $c.Source -notlike '*WindowsApps*') { $py = $c.Source }
if (-not $py) {
  Write-Host 'Downloading a small private copy of Python...'
  Invoke-WebRequest 'https://www.python.org/ftp/python/3.12.8/python-3.12.8-embed-amd64.zip' -OutFile "$d\py.zip" -UseBasicParsing
  Expand-Archive "$d\py.zip" "$d\py" -Force
  $py = "$d\py\python.exe"
}
$a = New-ScheduledTaskAction -Execute $py -Argument ('"' + $d + '\netmon_probe.py" --config "' + $d + '\config.json"') -WorkingDirectory $d
$t = New-ScheduledTaskTrigger -AtStartup
$s = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
Register-ScheduledTask -TaskName NetMonProbe -Action $a -Trigger $t -Settings $s -User SYSTEM -RunLevel Highest -Force | Out-Null
Stop-ScheduledTask -TaskName NetMonProbe -ErrorAction SilentlyContinue
Start-ScheduledTask -TaskName NetMonProbe
Write-Host 'Done. NetMon probe is installed and running. Go back to the dashboard: devices appear in about a minute.'
