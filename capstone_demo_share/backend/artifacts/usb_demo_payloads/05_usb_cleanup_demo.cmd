@echo off
setlocal
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v DFIRUsbDemo /f >nul 2>nul
powershell -NoProfile -ExecutionPolicy Bypass -Command "$entry=[ordered]@{timestamp=(Get-Date).ToUniversalTime().ToString('o');action='usb_cleanup';process='05_usb_cleanup_demo.cmd';target='HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DFIRUsbDemo';value='Removed DFIR USB demo Run key if present'}; ($entry|ConvertTo-Json -Compress) | Add-Content -Path (Join-Path $env:LOCALAPPDATA 'DFIRUsbDemo\activity.jsonl')"
timeout /t 5 /nobreak >nul
endlocal
