@echo off
setlocal EnableExtensions

set "ROOT_DIR=%~dp0"
if "%ROOT_DIR:~-1%"=="\" set "ROOT_DIR=%ROOT_DIR:~0,-1%"
set "BACKEND_DIR=%ROOT_DIR%\backend"
set "FRONTEND_DIR=%ROOT_DIR%\frontend"
set "VENV_DIR=%BACKEND_DIR%\venv"

echo ==================================================
echo   SafeMate AI - Launcher
echo ==================================================
echo.

if not exist "%BACKEND_DIR%\main.py" (
    echo [ERROR] Could not find "%BACKEND_DIR%\main.py".
    pause
    exit /b 1
)

if not exist "%FRONTEND_DIR%\package.json" (
    echo [ERROR] Could not find "%FRONTEND_DIR%\package.json".
    pause
    exit /b 1
)

REM 1. Check/create backend virtual environment and install dependencies
if not exist "%VENV_DIR%\Scripts\python.exe" (
    echo [1/4] Creating Python virtual environment in backend\venv...
    python -m venv "%VENV_DIR%"
    if errorlevel 1 (
        echo [ERROR] Failed to create Python virtual environment. Ensure Python 3 is installed and on PATH.
        pause
        exit /b 1
    )
    echo [1/4] Installing backend dependencies from requirements.txt...
    "%VENV_DIR%\Scripts\python.exe" -m pip install --upgrade pip
    "%VENV_DIR%\Scripts\python.exe" -m pip install -r "%BACKEND_DIR%\requirements.txt"
    if errorlevel 1 (
        echo [ERROR] Failed to install backend dependencies.
        pause
        exit /b 1
    )
) else (
    echo [1/4] Found existing backend\venv. Skipping venv setup.
)

REM 2. Start FastAPI backend server in a background window
echo [2/4] Starting FastAPI backend on http://127.0.0.1:8000 ...
start "SafeMate AI Backend" /D "%BACKEND_DIR%" "%VENV_DIR%\Scripts\uvicorn.exe" main:app --host 127.0.0.1 --port 8000

REM Give the backend a moment to bind port 8000
timeout /t 3 /nobreak >nul

REM 3. Check/install frontend npm packages
pushd "%FRONTEND_DIR%"
if not exist "%FRONTEND_DIR%\node_modules" (
    echo [3/4] Installing frontend dependencies ^(npm install^)...
    call npm install
    if errorlevel 1 (
        echo [ERROR] npm install failed inside frontend.
        popd
        pause
        exit /b 1
    )
) else (
    echo [3/4] Found existing frontend\node_modules. Skipping npm install.
)

REM 4. Launch the SafeMate AI Electron/Vite desktop app
echo [4/4] Launching SafeMate AI Desktop App...
call npm run electron:dev
popd

endlocal
