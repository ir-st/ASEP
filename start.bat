@echo off
title AgentSec Platform
cd /d "%~dp0"
set PORT=8000

REM If the platform is already running, just open the browser.
netstat -ano | findstr ":%PORT% " | findstr "LISTENING" >nul
if not errorlevel 1 goto OPEN

where py >nul 2>nul
if not errorlevel 1 (set PY=py -3) else (set PY=python)

echo [agentsec] starting AgentSec platform...
start "agentsec-platform" /min %PY% run.py

set /a n=0
:WAIT
netstat -ano | findstr ":%PORT% " | findstr "LISTENING" >nul
if not errorlevel 1 goto OPEN
set /a n+=1
if %n% geq 30 goto TIMEOUT
timeout /t 1 /nobreak >nul
goto WAIT

:TIMEOUT
echo [agentsec] timeout: port %PORT% is not ready. Check the agentsec-platform window.
pause
exit /b 1

:OPEN
echo [agentsec] platform is running: http://127.0.0.1:%PORT%/
start "" "http://127.0.0.1:%PORT%/"
exit /b 0
