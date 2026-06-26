@echo off
setlocal
start "" notepad.exe
powershell -NoProfile -ExecutionPolicy Bypass -Command "$entry=[ordered]@{timestamp=(Get-Date).ToUniversalTime().ToString('o');action='usb_process_execution';process='03_usb_process_launch.cmd';target='notepad.exe';value='Launched Notepad from USB demo script'}; ($entry|ConvertTo-Json -Compress) | Add-Content -Path (Join-Path $env:LOCALAPPDATA 'DFIRUsbDemo\activity.jsonl')"
timeout /t 10 /nobreak >nul
endlocal
