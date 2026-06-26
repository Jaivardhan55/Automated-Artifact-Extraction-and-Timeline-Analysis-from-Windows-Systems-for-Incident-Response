@echo off
setlocal
set LOGDIR=%LOCALAPPDATA%\DFIRUsbDemo
if not exist "%LOGDIR%" mkdir "%LOGDIR%"
set OUT=%LOGDIR%\usb_drop_marker.txt
echo DFIR USB demo file-drop from %~f0 at %DATE% %TIME%> "%OUT%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$entry=[ordered]@{timestamp=(Get-Date).ToUniversalTime().ToString('o');action='usb_file_drop';process='01_usb_file_drop.cmd';target=$env:OUT;value='Created benign marker file from USB script'}; ($entry|ConvertTo-Json -Compress) | Add-Content -Path (Join-Path $env:LOCALAPPDATA 'DFIRUsbDemo\activity.jsonl')"
timeout /t 10 /nobreak >nul
endlocal
