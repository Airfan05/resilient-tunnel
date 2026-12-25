# run_tunnel.ps1: Supervisor script for demo API, relay server, and local agent with static publishing & worldwide phone access

Write-Host "Starting Resilient Tunnel stack with Website Publisher & Phone Access..." -ForegroundColor Cyan

# Terminate any stray processes
Get-Process -Name demo,server,agent,cloudflared -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

$sitePath = "$PSScriptRoot\published_site"
if (!(Test-Path $sitePath)) {
    New-Item -ItemType Directory -Path $sitePath -Force | Out-Null
}

$demo = Start-Process -FilePath "$PSScriptRoot\bin\demo.exe" -ArgumentList "-portA 3001 -portB 8081" -PassThru
$server = Start-Process -FilePath "$PSScriptRoot\bin\server.exe" -ArgumentList "-port 8000 -domain localhost:8000" -PassThru
Start-Sleep -Seconds 1

Write-Host "Services started (Demo PID: $($demo.Id), Server PID: $($server.Id))"
Write-Host "Now starting Agent in foreground..."

try {
    # Run Agent in foreground with static file hosting on / and API multiplexing on /api
    & "$PSScriptRoot\bin\agent.exe" `
        -subdomain myapp `
        -routes "/api=http://localhost:8081,/=dir:$sitePath" `
        -ui :4040 `
        -public
} finally {
    Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
    Stop-Process -Id $demo.Id -Force -ErrorAction SilentlyContinue
    Get-Process -Name cloudflared -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
