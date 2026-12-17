@echo off
setlocal
cd /d "%~dp0"

echo ================================================================
echo  DB2WORM - Portable Desktop Quick-Start (Windows)
echo ================================================================
echo.

if exist "%~dp0db2worm.toml" goto :have_config

echo [1/3] Creating local starter configuration (db2worm.toml + data\)...
"%~dp0db2wormd.exe" init-config --output "%~dp0db2worm.toml" --data-dir "%~dp0data"
if errorlevel 1 goto :init_failed
goto :launch_ui

:have_config
echo [1/3] Using existing local db2worm.toml...

:launch_ui
echo [2/3] Waiting for http://127.0.0.1:8742/health before opening browser...
start "" /b powershell -NoProfile -WindowStyle Hidden -Command "for($i=0;$i -lt 40;$i++){try{if((Invoke-WebRequest -UseBasicParsing -TimeoutSec 1 'http://127.0.0.1:8742/health').StatusCode -eq 200){Start-Process 'http://127.0.0.1:8742/settings';break}}catch{};Start-Sleep -Milliseconds 250}"

echo [3/3] Starting db2wormd (press Ctrl+C to stop cleanly)...
echo.
"%~dp0db2wormd.exe" serve --config "%~dp0db2worm.toml"
if errorlevel 1 goto :run_failed
goto :eof

:init_failed
echo Failed to initialize db2worm.toml.
pause
exit /b 1

:run_failed
echo.
echo db2wormd exited with an error. Check the output above.
pause
exit /b 1
