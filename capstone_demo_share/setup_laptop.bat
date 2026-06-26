@echo off
setlocal

cd /d "%~dp0"

echo [1/5] Checking Python...
python --version >nul 2>&1
if errorlevel 1 (
  echo Python 3.11+ is required and was not found in PATH.
  exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
  echo [2/5] Creating virtual environment...
  python -m venv .venv
  if errorlevel 1 exit /b 1
) else (
  echo [2/5] Virtual environment already exists.
)

echo [3/5] Installing backend requirements...
call ".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 exit /b 1
call ".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 exit /b 1

echo [4/5] Building frontend bundle...
where npm >nul 2>&1
if errorlevel 1 (
  if exist "frontend\dist\index.html" (
    echo npm not found. Using existing built frontend bundle.
  ) else (
    echo Node.js + npm are required at least once to build frontend\dist.
    exit /b 1
  )
) else (
  pushd frontend
  call npm install
  if errorlevel 1 (
    popd
    exit /b 1
  )
  call npm run build
  if errorlevel 1 (
    popd
    exit /b 1
  )
  popd
)

echo [5/5] Seeding safe demo data...
call ".venv\Scripts\python.exe" -c "from backend.demo.service import seed_diverse_demo_events; import json; print(json.dumps(seed_diverse_demo_events(target_events=720, seed=20260407, replace_existing=True), indent=2))"
if errorlevel 1 exit /b 1

echo.
echo Setup complete.
echo Launch the app with run_demo_app.bat
endlocal
