$ErrorActionPreference = 'Continue'
$py = "$env:USERPROFILE\AppData\Local\Python\bin\python.exe"
$claude = "$env:USERPROFILE\.local\bin\claude.exe"

# Long prompt keeps claude.exe alive long enough to scan its full memory.
$prompt = '"Write a detailed 3000 word technical essay about the history of operating systems, one section at a time, slowly."'
$c = Start-Process -FilePath $claude -ArgumentList @('-p', $prompt) -PassThru -WindowStyle Hidden
Write-Output "claude PID: $($c.Id)"
Start-Sleep -Seconds 5

Write-Output "=== jwtscan (Windows reader) against live claude.exe ==="
& $py "$env:USERPROFILE\jwtscan.py" $c.Id --no-color --show-token 2>&1

Stop-Process -Id $c.Id -Force -ErrorAction SilentlyContinue
Write-Output "=== claude scan done ==="
