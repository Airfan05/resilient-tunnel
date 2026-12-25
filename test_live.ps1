$demoProc = Start-Process -FilePath ".\bin\demo.exe" -ArgumentList "-portA 3001 -portB 8081" -PassThru -NoNewWindow
$serverProc = Start-Process -FilePath ".\bin\server.exe" -ArgumentList "-port 8000 -domain localhost:8000" -PassThru -NoNewWindow
Start-Sleep -Seconds 1
$agentProc = Start-Process -FilePath ".\bin\agent.exe" -ArgumentList "-subdomain liveapp -routes /api=http://localhost:8081,/=http://localhost:3001 -ui :4040" -PassThru -NoNewWindow

Start-Sleep -Seconds 2

try {
    Write-Host "`n1. Testing Frontend through tunnel (port 3001):" -ForegroundColor Cyan
    $frontRes = Invoke-WebRequest -Uri "http://localhost:8000/t/liveapp/" -UseBasicParsing
    Write-Host "Status: $($frontRes.StatusCode), Content length: $($frontRes.Content.Length) bytes"

    Write-Host "`n2. Testing Backend Webhook through tunnel (port 8081):" -ForegroundColor Cyan
    $body = '{"event":"payment.received","amount":4200}'
    $postRes = Invoke-RestMethod -Uri "http://localhost:8000/t/liveapp/api/webhook" -Method Post -ContentType "application/json" -Body $body
    Write-Host "Webhook Response: $($postRes | ConvertTo-Json -Compress)"

    Write-Host "`n3. Checking Request Inspector at localhost:4040:" -ForegroundColor Cyan
    $logs = Invoke-RestMethod -Uri "http://localhost:4040/api/requests"
    Write-Host "Captured requests count in Inspector: $($logs.Count)"
    $firstId = $logs[0].id
    Write-Host "First captured request ID: $firstId (Path: $($logs[0].path), Method: $($logs[0].method))"

    Write-Host "`n4. Testing Webhook Replay via Inspector API:" -ForegroundColor Cyan
    $replayRes = Invoke-RestMethod -Uri "http://localhost:4040/api/replay/$firstId" -Method Post
    Write-Host "Replay Status: $($replayRes.status_code), Stream: $($replayRes.stream_id)"

    Write-Host "`n5. Checking Updated Inspector Stats:" -ForegroundColor Cyan
    $stats = Invoke-RestMethod -Uri "http://localhost:4040/api/stats"
    Write-Host "Stats: TotalRequests=$($stats.total_requests), AvgDuration=$($stats.avg_duration_ms)ms, Online=$($stats.is_connected)"

    Write-Host "`n✅ LIVE VERIFICATION COMPLETED SUCCESSFULLY!" -ForegroundColor Green
} finally {
    Write-Host "Cleaning up processes..."
    Stop-Process -Id $agentProc.Id -Force -ErrorAction SilentlyContinue
    Stop-Process -Id $serverProc.Id -Force -ErrorAction SilentlyContinue
    Stop-Process -Id $demoProc.Id -Force -ErrorAction SilentlyContinue
}
