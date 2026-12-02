@echo off
title ThreaSense - Barangay Intelligence System
color 0A
setlocal
cd /d "%~dp0"
rem Never write .pyc files into a read-only deployment folder.
set PYTHONDONTWRITEBYTECODE=1
echo.
echo  ============================================================
echo    ThreaSense: Intelligent Incident Reporting System
echo  ============================================================
echo.

python --version >nul 2>&1
IF ERRORLEVEL 1 (
  echo  [ERROR] Python not found!
  echo  Please install Python from https://python.org
  echo  IMPORTANT: Check "Add Python to PATH" during install!
  pause
  exit /b
)

if not defined THREASENSE_PORT set THREASENSE_PORT=5000

echo  [1/3] Installing required packages...
python -m pip install -r "%~dp0requirements.txt" --quiet --no-warn-script-location
if errorlevel 1 (
  echo  [WARN] Pinned install failed; trying unpinned fallback...
  python -m pip install flask flask-sqlalchemy werkzeug reportlab cryptography waitress numpy scipy scikit-learn --quiet --no-warn-script-location
)

echo  [2/3] Snapshotting the database...
python "%~dp0backup.py"
if errorlevel 1 echo  [WARN] Snapshot skipped (first run, or database not created yet).

echo  [3/3] Starting ThreaSense server...
echo.
echo  ============================================================
echo    Your browser will open automatically at:
echo    http://localhost:%THREASENSE_PORT%
echo    (if it does not, open that address manually)
echo.
echo    Database : instance\threaSense.db
echo    Backups  : backups\
echo    Accounts : first-run passwords are printed once; see DEPLOYMENT.md
echo  ============================================================
echo.

rem Wait for the server to be ready, then open the default browser.
start "" /b python "%~dp0open_browser.py" >nul 2>&1

python app.py
pause
