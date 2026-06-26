@echo off
setlocal
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v DFIRUsbDemo /t REG_SZ /d "notepad.exe" /f >nul
powershell -NoProfile -ExecutionPolicy Bypass -Command "$entry=[ordered]@{timestamp=(Get-Date).ToUniversalTime().ToString('o');action='usb_registry_persistence';process='02_usb_registry_persistence.cmd';target='HKCU\Software\Microsoft\Windows\CurrentVersion\Run\DFIRUsbDemo';value='Set benign Run key to notepad.exe'}; ($entry|ConvertTo-Json -Compress) | Add-Content -Path (Join-Path $env:LOCALAPPDATA 'DFIRUsbDemo\activity.jsonl')"
timeout /t 10 /nobreak >nul
endlocal
