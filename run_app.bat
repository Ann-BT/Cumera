@echo off
pushd "%~dp0"
title Cumera

set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

set "PYTHON_BIN="
if exist ".venv\Scripts\python.exe" set "PYTHON_BIN=.venv\Scripts\python.exe"
if not defined PYTHON_BIN if exist "..\.venv\Scripts\python.exe" set "PYTHON_BIN=..\.venv\Scripts\python.exe"

if not defined PYTHON_BIN (
    for /f "usebackq delims=" %%I in (`python -c "import sys;print(sys.executable)" 2^>nul`) do call :CHECK_PY "%%I"
)
if not defined PYTHON_BIN (
    for /f "usebackq delims=" %%I in (`py -3 -c "import sys;print(sys.executable)" 2^>nul`) do call :CHECK_PY "%%I"
)
goto :AFTER_DETECT

:CHECK_PY
if defined PYTHON_BIN goto :EOF
if "%~1"=="" goto :EOF
if not exist "%~1" goto :EOF
"%~1" -c "import sys; raise SystemExit(0 if sys.version_info[:2]>=(3,9) else 1)" >nul 2>nul
if not errorlevel 1 set "PYTHON_BIN=%~1"
goto :EOF

:AFTER_DETECT
if not defined PYTHON_BIN (
    echo [ERROR] Khong tim thay moi truong Python! Vui long chay setup.bat truoc.
    pause
    popd
    exit /b 1
)

echo ==========================================================
echo   CUMERA - KHOI CHAY UNG DUNG
echo ==========================================================

set "APP_URL=http://127.0.0.1:8765"
set "SERVER_LOG=%CD%\cumera_server.log"

:: 1. Kiem tra neu Backend Server da chay san tren cong 8765
"%PYTHON_BIN%" -c "import urllib.request; urllib.request.urlopen('%APP_URL%/', timeout=1)" >nul 2>nul
if not errorlevel 1 (
    echo [OK] Backend Server da san sang tai %APP_URL%
    goto :OPEN_APP
)

:: 2. Khoi chay Backend Web Server chay ngam (an cua so console), ghi toan bo
::    stdout/stderr vao cumera_server.log de con xem loi that neu khoi dong that bai
::    (truoc day dung pythonw.exe khong redirect gi ca -> loi bi mat trang, server
::    "cham khoi dong mai khong len" ma khong ro nguyen nhan).
if exist "%SERVER_LOG%" del /f /q "%SERVER_LOG%" >nul 2>nul
echo [*] Dang khoi dong Backend Web Server tren cong 8765...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
    "Start-Process -FilePath '%PYTHON_BIN%' -ArgumentList 'toolkit_web_server.py' -WorkingDirectory '%CD%' -WindowStyle Hidden -RedirectStandardOutput '%SERVER_LOG%' -RedirectStandardError '%SERVER_LOG%.err'"

:: 3. Cho toi khi Server phan hoi HTTP 200 (toi da ~30 giay, du thoi gian cho
::    lan khoi dong dau tien bi Windows Defender/antivirus quet cham)
echo [*] Dang cho Backend Server san sang...
"%PYTHON_BIN%" -c "import time,sys,urllib.request; exec('for i in range(75):\n try: urllib.request.urlopen(sys.argv[1],timeout=1); sys.exit(0)\n except Exception: time.sleep(0.4)\nsys.exit(1)')" "%APP_URL%/" >nul 2>nul
if errorlevel 1 (
    echo.
    echo [ERROR] Backend Server khong the khoi dong tren cong 8765!
    echo         Noi dung loi ghi tai: %SERVER_LOG%.err
    echo ----------------------------------------------------------
    if exist "%SERVER_LOG%.err" type "%SERVER_LOG%.err"
    if exist "%SERVER_LOG%" type "%SERVER_LOG%"
    echo ----------------------------------------------------------
    echo         Neu khong thay dong nao o tren, hay thu chay thu cong:
    echo         "%PYTHON_BIN%" toolkit_web_server.py
    pause
    popd
    exit /b 1
)

:OPEN_APP
echo [*] Dang mo giao dien ung dung Cumera...
if exist "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" (
    start "" "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" --app="%APP_URL%" --user-data-dir="%TEMP%\cumera_edge_profile" --no-first-run
    popd
    exit /b 0
)
if exist "%ProgramFiles%\Microsoft\Edge\Application\msedge.exe" (
    start "" "%ProgramFiles%\Microsoft\Edge\Application\msedge.exe" --app="%APP_URL%" --user-data-dir="%TEMP%\cumera_edge_profile" --no-first-run
    popd
    exit /b 0
)
if exist "%LocalAppData%\Microsoft\Edge\Application\msedge.exe" (
    start "" "%LocalAppData%\Microsoft\Edge\Application\msedge.exe" --app="%APP_URL%" --user-data-dir="%TEMP%\cumera_edge_profile" --no-first-run
    popd
    exit /b 0
)

if exist "%ProgramFiles%\Google\Chrome\Application\chrome.exe" (
    start "" "%ProgramFiles%\Google\Chrome\Application\chrome.exe" --app="%APP_URL%" --user-data-dir="%TEMP%\cumera_chrome_profile" --no-first-run
    popd
    exit /b 0
)
if exist "%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe" (
    start "" "%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe" --app="%APP_URL%" --user-data-dir="%TEMP%\cumera_chrome_profile" --no-first-run
    popd
    exit /b 0
)
if exist "%LocalAppData%\Google\Chrome\Application\chrome.exe" (
    start "" "%LocalAppData%\Google\Chrome\Application\chrome.exe" --app="%APP_URL%" --user-data-dir="%TEMP%\cumera_chrome_profile" --no-first-run
    popd
    exit /b 0
)

echo [*] Mo tren trinh duyet mac dinh...
start "" "%APP_URL%"
popd
exit /b 0
