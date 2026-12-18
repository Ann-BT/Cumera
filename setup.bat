@echo off
pushd "%~dp0"
title Cumera Setup - Environment Installer

echo ==========================================================
echo   CUMERA - CAI DAT MOI TRUONG TREN WINDOWS
echo ==========================================================
echo.

set "SYS_PYTHON="

:: 1. Kiem tra 'python' trong PATH (bo qua Microsoft Store stub)
for /f "usebackq delims=" %%I in (`python -c "import sys,venv;print(sys.executable)" 2^>nul`) do call :CHECK_PY "%%I"
if defined SYS_PYTHON goto :FOUND_PYTHON

:: 2. Kiem tra 'python3' trong PATH
for /f "usebackq delims=" %%I in (`python3 -c "import sys,venv;print(sys.executable)" 2^>nul`) do call :CHECK_PY "%%I"
if defined SYS_PYTHON goto :FOUND_PYTHON

:: 3. Kiem tra Windows Python Launcher 'py -3'
for /f "usebackq delims=" %%I in (`py -3 -c "import sys,venv;print(sys.executable)" 2^>nul`) do call :CHECK_PY "%%I"
if defined SYS_PYTHON goto :FOUND_PYTHON

:: 4. Quet cac thu muc cai dat Python pho bien tren Windows
for %%V in (315 314 313 312 311 310 39) do (
    call :CHECK_PY "%LocalAppData%\Programs\Python\Python%%V\python.exe"
    call :CHECK_PY "%ProgramFiles%\Python%%V\python.exe"
    call :CHECK_PY "C:\Python%%V\python.exe"
)
if defined SYS_PYTHON goto :FOUND_PYTHON

echo [ERROR] Khong tim thay Python ^>= 3.9 hop le tren he thong!
echo.
echo Huong dan khac phuc:
echo   1. Tai Python tu: https://www.python.org/downloads/
echo   2. Khi cai dat, nho tich chon "Add python.exe to PATH"
echo   3. Chay lai file setup.bat nay sau khi cai xong
echo.
pause
popd
exit /b 1

:CHECK_PY
if defined SYS_PYTHON goto :EOF
if "%~1"=="" goto :EOF
if not exist "%~1" goto :EOF
"%~1" -c "import sys,venv; raise SystemExit(0 if sys.version_info[:2]>=(3,9) else 1)" >nul 2>nul
if not errorlevel 1 set "SYS_PYTHON=%~1"
goto :EOF

:FOUND_PYTHON
echo [OK] Phat hien Python: "%SYS_PYTHON%"
"%SYS_PYTHON%" --version

:: Don dep .venv neu bi tao do dang truoc do
if exist ".venv" if not exist ".venv\Scripts\python.exe" (
    echo [*] Phat hien .venv chua hoan chinh, dang tao lai...
    rmdir /s /q ".venv"
)

if exist ".venv\Scripts\python.exe" goto :VENV_READY

echo [*] Dang khoi tao moi truong ao Python .venv...
"%SYS_PYTHON%" -m venv ".venv"
if errorlevel 1 (
    echo [ERROR] Khong the tao moi truong ao .venv!
    echo         Thu chuot phai vao setup.bat va chon "Run as administrator".
    pause
    popd
    exit /b 1
)
goto :VENV_DONE

:VENV_READY
echo [OK] Moi truong ao .venv da san sang.

:VENV_DONE
set "VENV_PY=.venv\Scripts\python.exe"

"%VENV_PY%" -m pip --version >nul 2>nul
if errorlevel 1 (
    echo [*] Dang khoi tao pip trong .venv...
    "%VENV_PY%" -m ensurepip --upgrade
)

echo [*] Dang nang cap pip...
"%VENV_PY%" -m pip install --upgrade pip --disable-pip-version-check

echo [*] Dang cai dat thu vien tu requirements.txt...
"%VENV_PY%" -m pip install --prefer-binary --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
    echo.
    echo [ERROR] Co loi xay ra khi cai dat thu vien Python!
    echo         Kiem tra ket noi Internet hoac thu tat Firewall/Proxy roi chay lai setup.bat.
    pause
    popd
    exit /b 1
)

if not exist "config.json" if exist "config.example.json" (
    echo [*] Dang tao config.json tu config.example.json...
    copy /Y "config.example.json" "config.json" >nul
)

if not exist "captures" mkdir "captures"
if not exist "captures\evidence" mkdir "captures\evidence"
if not exist "captures\evidence\ComMech" mkdir "captures\evidence\ComMech"
if not exist "captures\evidence\AuthMech" mkdir "captures\evidence\AuthMech"

echo [*] Dang tao bieu tuong Cumera tren Desktop...
set "CUMERA_DIR=%CD%"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ws = New-Object -ComObject WScript.Shell; $desk = [Environment]::GetFolderPath('Desktop'); $s = $ws.CreateShortcut((Join-Path $desk 'Cumera.lnk')); $s.TargetPath = Join-Path $env:CUMERA_DIR 'run_app.bat'; $s.WindowStyle = 7; $s.IconLocation = Join-Path $env:CUMERA_DIR 'assets\cumera.ico'; $s.WorkingDirectory = $env:CUMERA_DIR; $s.Save()" >nul 2>nul
if not errorlevel 1 (
    echo [OK] Da tao shortcut Cumera tren Desktop!
) else (
    echo [!] Khong the tu dong tao icon Desktop, ban hay chay truc tiep run_app.bat.
)

echo.
echo [*] Dang kiem tra cac cong cu ngoai can thiet (Wireshark, Nmap)...
set "MISSING_TOOLS="
where tshark >nul 2>nul
if errorlevel 1 if not exist "%ProgramFiles%\Wireshark\tshark.exe" if not exist "%ProgramFiles(x86)%\Wireshark\tshark.exe" set "MISSING_TOOLS=1"
where nmap >nul 2>nul
if errorlevel 1 if not exist "%ProgramFiles%\Nmap\nmap.exe" if not exist "%ProgramFiles(x86)%\Nmap\nmap.exe" set "MISSING_TOOLS=1"
if defined MISSING_TOOLS (
    echo [!] CANH BAO: Khong tim thay Wireshark va/hoac Nmap tren he thong.
    echo     App van chay duoc nhung cac chuc nang bat PCAP ^(bang chung^) va
    echo     quet cong/cipher se KHONG hoat dong neu thieu.
    echo     Tai Wireshark ^(kem Npcap^): https://www.wireshark.org/download.html
    echo     Tai Nmap:                   https://nmap.org/download.html
) else (
    echo [OK] Da phat hien Wireshark/tshark va Nmap.
)

echo.
echo ==========================================================
echo [OK] CAI DAT CUMERA HOAN TAT THANH CONG!
echo.
echo Cach su dung:
echo   1. Mo Giao dien App:  Nhap dup run_app.bat ^(hoac icon Cumera tren Desktop^)
echo   2. Giao dien CLI:     Nhap dup run_suite.bat
echo   3. Cap nhat App:      Nhap dup update.bat ^(hoac nut Cap nhat trong App^)
echo ==========================================================
pause
popd
exit /b 0
