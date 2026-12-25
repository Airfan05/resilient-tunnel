# stop.ps1: Terminate running demo, server, and agent processes
Write-Host "Stopping all running tunnel processes..." -ForegroundColor Yellow
$procs = Get-Process -Name demo,server,agent -ErrorAction SilentlyContinue
if ($procs) {
    $procs | ForEach-Object {
        Write-Host "Stopping $($_.ProcessName) (PID $($_.Id))..."
        Stop-Process -Id $_.Id -Force
    }
    Write-Host "All tunnel processes stopped successfully." -ForegroundColor Green
} else {
    Write-Host "No active tunnel processes found." -ForegroundColor DarkGray
}
