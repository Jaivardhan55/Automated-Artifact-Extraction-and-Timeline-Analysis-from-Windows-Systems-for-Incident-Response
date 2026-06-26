@echo off
setlocal
set LOGDIR=%LOCALAPPDATA%\DFIRUsbDemo
if not exist "%LOGDIR%" mkdir "%LOGDIR%"
(echo Hostname: %COMPUTERNAME% & whoami) > "%LOGDIR%\host_inventory.txt"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$entry=[ordered]@{timestamp=(Get-Date).ToUniversalTime().ToString('o');action='usb_collection_simulation';process='04_usb_collection_sim.cmd';target=(Join-Path $env:LOCALAPPDATA 'DFIRUsbDemo\host_inventory.txt');value='Collected benign hostname/whoami output'}; ($entry|ConvertTo-Json -Compress) | Add-Content -Path (Join-Path $env:LOCALAPPDATA 'DFIRUsbDemo\activity.jsonl')"
timeout /t 10 /nobreak >nul
endlocal
