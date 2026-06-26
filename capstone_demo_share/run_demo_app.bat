@echo off
setlocal

cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
  echo Virtual environment not found. Run setup_friend_laptop.bat first.
  exit /b 1
)

if not exist "frontend\dist\index.html" (
  echo Frontend bundle not found. Run setup_friend_laptop.bat first.
  exit /b 1
)

set APP_ENV=demo
set DATABASE_URL=sqlite:///%cd:\=/%/backend/storage/dfir.db

start "" http://127.0.0.1:8000
call ".venv\Scripts\python.exe" -m uvicorn backend.api.main:app --host 127.0.0.1 --port 8000

endlocal
