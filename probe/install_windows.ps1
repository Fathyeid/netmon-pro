# Installs the NetMon probe as a scheduled task that starts at boot. Run in PowerShell as Administrator.
$ErrorActionPreference = "Stop"
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$dir = "C:\ProgramData\NetMonProbe"
New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item "$src\netmon_probe.py" $dir -Force
if (Test-Path "$src\config.json") { Copy-Item "$src\config.json" $dir -Force }
if (-not (Test-Path "$dir\config.json")) { throw "config.json missing (download it from the dashboard: Settings > Probes)" }
$py = (Get-Command python -ErrorAction SilentlyContinue).Source
if (-not $py) { throw "Python 3 not found. Install it from python.org (tick 'Add to PATH') and run again." }
$act = New-ScheduledTaskAction -Execute $py -Argument "`"$dir\netmon_probe.py`" --config `"$dir\config.json`"" -WorkingDirectory $dir
$trg = New-ScheduledTaskTrigger -AtStartup
$set = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
Register-ScheduledTask -TaskName "NetMonProbe" -Action $act -Trigger $trg -Settings $set -User "SYSTEM" -RunLevel Highest -Force | Out-Null
Start-ScheduledTask -TaskName "NetMonProbe"
Write-Host "Installed and started. It will auto-start with Windows."
