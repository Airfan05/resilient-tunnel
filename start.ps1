# start.ps1: Launch demo backend, relay server, and local agent

Write-Host "Stopping any existing tunnel processes..." -ForegroundColor Yellow
Get-Process -Name demo,server,agent -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

Write-Host "1. Launching Demo Local Services (ports 3001 & 8081)..." -ForegroundColor Cyan
$demo = Start-Process -FilePath "$PSScriptRoot\bin\demo.exe" -ArgumentList "-portA 3001 -portB 8081" -PassThru -NoNewWindow

Write-Host "2. Launching Remote Relay Server (port 8000)..." -ForegroundColor Cyan
$server = Start-Process -FilePath "$PSScriptRoot\bin\server.exe" -ArgumentList "-port 8000 -domain localhost:8000" -PassThru -NoNewWindow
Start-Sleep -Seconds 1

Write-Host "3. Launching Local Agent (subdomain: myapp, UI: :4040)..." -ForegroundColor Cyan
$agent = Start-Process -FilePath "$PSScriptRoot\bin\agent.exe" -ArgumentList "-subdomain myapp -routes /api=http://localhost:8081,/=http://localhost:3001 -ui :4040" -PassThru -NoNewWindow

Start-Sleep -Seconds 2

Write-Host "`nVerifying endpoints..." -ForegroundColor Green
try {
    $res4040 = Invoke-WebRequest -Uri "http://localhost:4040/" -UseBasicParsing -TimeoutSec 3
    Write-Host "✔ Request Inspector is ONLINE at: http://localhost:4040" -ForegroundColor Green
} catch {
    Write-Host "✖ Request Inspector failed: $_" -ForegroundColor Red
}

try {
    $res8000 = Invoke-WebRequest -Uri "http://localhost:8000/t/myapp/" -UseBasicParsing -TimeoutSec 3
    Write-Host "✔ Public Tunnel is ONLINE at:   http://localhost:8000/t/myapp/" -ForegroundColor Green
} catch {
    Write-Host "✖ Public Tunnel failed: $_" -ForegroundColor Red
}

Write-Host "`nAll processes are running in background!" -ForegroundColor Cyan
Write-Host "PIDs: Demo=$($demo.Id), Server=$($server.Id), Agent=$($agent.Id)"
Write-Host "Run .\stop.ps1 anytime to shut them down."
