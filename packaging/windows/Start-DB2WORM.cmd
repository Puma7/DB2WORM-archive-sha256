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
set "DB2WORM_CFG=%~dp0db2worm.toml"
set "DB2WORM_ADDR=127.0.0.1:8742"
for /f "usebackq delims=" %%A in (`powershell -NoProfile -Command "$raw = Get-Content -Raw -LiteralPath $env:DB2WORM_CFG -ErrorAction SilentlyContinue; if ($raw -match '(?m)^\s*bind_addr\s*=\s*\x22([^\x22]+)\x22') { $a = $Matches[1].Trim() } else { $a = '127.0.0.1:8742' }; $a = $a -replace '^0\.0\.0\.0:', '127.0.0.1:' -replace '^\[::\]:', '127.0.0.1:'; Write-Output $a"`) do set "DB2WORM_ADDR=%%A"

powershell -NoProfile -Command "try { if ((Invoke-WebRequest -UseBasicParsing -TimeoutSec 1 ('http://' + $env:DB2WORM_ADDR + '/health')).StatusCode -eq 200) { exit 0 } } catch {}; exit 1"
if not errorlevel 1 goto :already_running

echo [2/3] Waiting for http://%DB2WORM_ADDR%/health before opening browser...
start "" /b powershell -NoProfile -WindowStyle Hidden -Command "$u='http://' + $env:DB2WORM_ADDR; for($i=0;$i -lt 40;$i++){try{if((Invoke-WebRequest -UseBasicParsing -TimeoutSec 1 ($u + '/health')).StatusCode -eq 200){Start-Process ($u + '/settings');break}}catch{};Start-Sleep -Milliseconds 250}"

echo [3/3] Starting db2wormd (press Ctrl+C to stop cleanly)...
echo.
"%~dp0db2wormd.exe" serve --config "%~dp0db2worm.toml"
if errorlevel 1 goto :run_failed
goto :eof

:already_running
echo [2/3] DB2WORM is already running on http://%DB2WORM_ADDR% (e.g., Windows Service).
echo       Opening existing Web UI instead of starting a conflicting second instance...
start "" "http://%DB2WORM_ADDR%/settings"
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
