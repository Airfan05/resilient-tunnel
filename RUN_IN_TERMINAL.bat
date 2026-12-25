@echo off
title Resilient Tunnel Stack
cd /d "%~dp0"
echo ===============================================================
echo        ⚡ RESILIENT TUNNEL - RUNNING IN LOCAL TERMINAL ⚡
echo ===============================================================
echo.
echo Starting Demo Services (:3001, :8081), Relay Server (:8000), and Agent (:4040)...
echo.
echo Public Tunnel:   http://localhost:8000/t/myapp/
echo Inspector UI:    http://localhost:4040
echo.
powershell -ExecutionPolicy Bypass -File .\run_tunnel.ps1
pause
