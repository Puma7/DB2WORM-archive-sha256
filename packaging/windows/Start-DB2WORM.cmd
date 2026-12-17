@echo off
setlocal
cd /d "%~dp0"

echo ================================================================
echo  DB2WORM - Portable Desktop Quick-Start (Windows)
echo ================================================================
echo.

if not exist "%~dp0db2worm.toml" (
  echo [1/3] Creating starter configuration: %~dp0db2worm.toml
  "%~dp0db2wormd.exe" init-config --output "%~dp0db2worm.toml" --data-dir "%~dp0data"
  if errorlevel 1 (
    echo Failed to initialize db2worm.toml.
    pause
    exit /b 1
  )
) else (
  echo [1/3] Using existing configuration: %~dp0db2worm.toml
)

echo [2/3] Opening local Web UI in your browser: http://127.0.0.1:8742/settings
start "" "http://127.0.0.1:8742/settings"

echo [3/3] Starting db2wormd (press Ctrl+C to stop cleanly)...
echo.
"%~dp0db2wormd.exe" serve --config "%~dp0db2worm.toml"
if errorlevel 1 (
  echo.
  echo db2wormd exited with an error. Check the output above.
  pause
)
