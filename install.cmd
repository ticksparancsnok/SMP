@echo off
rem Copyright (c) 2025-2026 Kiss Benedek, operating as "GG4Ever" (https://github.com/ticksparancsnok/SMP)
rem License: GNU AFFERO GENERAL PUBLIC LICENSE Version 3
rem Attribution required in modified versions: see NOTICE

rem SMP on Windows (Docker Desktop): runs install.sh with the bash of Git for Windows.
rem Put this file into an empty folder (e.g. C:\smp) and double-click it; options are passed on (install.cmd --help).
rem upgrade.cmd and uninstall.cmd run their .sh through this file (SMP_SCRIPT).
setlocal
cd /d "%~dp0"
if not defined SMP_SCRIPT set "SMP_SCRIPT=install.sh"

set "BASH="
for /f "delims=" %%g in ('where git.exe 2^>nul') do if not defined BASH if exist "%%~dpg..\bin\bash.exe" set "BASH=%%~dpg..\bin\bash.exe"
if not defined BASH if exist "%ProgramFiles%\Git\bin\bash.exe" set "BASH=%ProgramFiles%\Git\bin\bash.exe"
if not defined BASH if exist "%LocalAppData%\Programs\Git\bin\bash.exe" set "BASH=%LocalAppData%\Programs\Git\bin\bash.exe"
if not defined BASH (
    echo error: SMP's scripts need Git for Windows, for its bash. Install it, e.g.: winget install Git.Git
    pause
    exit /b 1
)

if "%SMP_SCRIPT%"=="install.sh" if not exist install.sh (
    curl.exe -fsSLO https://raw.githubusercontent.com/ticksparancsnok/SMP/main/install.sh
    if errorlevel 1 (
        echo error: couldn't download install.sh
        pause
        exit /b 1
    )
)

rem Container paths go to docker.exe as they are (Git's bash would turn /etc/... into C:/Program Files/Git/etc/...).
set MSYS_NO_PATHCONV=1
"%BASH%" "%SMP_SCRIPT%" %*
set "rc=%errorlevel%"
rem The window closes when this ends: keep what the script printed (the admin's one-time password) readable.
pause
exit /b %rc%
