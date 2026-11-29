@echo off
rem AegisScan launcher for Windows: one file for every way of starting it.
rem
rem   aegisscan.bat                       menu (what a double-click shows)
rem   aegisscan.bat local [options]       this project folder only
rem   aegisscan.bat any   [options]       any folder on this PC; restarts an old server and opens the browser
rem   aegisscan.bat share [-NewToken]     share through a free Cloudflare tunnel (needs deploy\tunnel\cloudflared.exe)
rem
rem Options for local and any:  [--rebuild] [--allow "D:\some\folder"] [--allow-any] [port]
rem   --rebuild    rebuild the React UI (it is also built when it has not been built yet)
rem   --allow      add a folder the server may scan (repeatable; added to AEGISSCAN_ALLOWED_ROOTS)
rem   --allow-any  let the server scan ANY folder (AEGISSCAN_ALLOW_ANY_PATH=1); "any" turns it on for you.
rem                Off by default; the localhost-only Host/Origin checks still apply.
rem Options for share are passed to deploy\tunnel\start-tunnel.ps1 (for example -NewToken, -Token, -NoTunnel).
rem Without a mode word the options go to "local", as the old run_aegisscan.bat did.
rem
rem Calls node directly instead of "npm run" because this project's folder name
rem contains "&", which cmd.exe would split on.

setlocal enabledelayedexpansion
cd /d "%~dp0"
title AegisScan

set "MODE=local"
set "FROM_MENU=0"
if "%~1"=="" goto menu
if /i "%~1"=="local" goto mode_local
if /i "%~1"=="any" goto mode_any
if /i "%~1"=="share" goto mode_share
if /i "%~1"=="help" goto usage
if /i "%~1"=="--help" goto usage
if /i "%~1"=="-h" goto usage
if /i "%~1"=="/?" goto usage
goto have_mode

:usage
echo.
echo   aegisscan.bat                      menu
echo   aegisscan.bat local [options]      this project folder only
echo   aegisscan.bat any   [options]      any folder on this PC, opens the browser
echo   aegisscan.bat share [options]      share through a free Cloudflare tunnel
echo.
echo   local and any options: [--rebuild] [--allow "folder"] [port]
echo   share options:         -NewToken, -Token ..., -NoTunnel  (passed to start-tunnel.ps1)
exit /b 0

:mode_local
set "MODE=local"
shift
goto have_mode

:mode_any
set "MODE=any"
shift
goto have_mode

:mode_share
set "MODE=share"
shift
goto have_mode

:menu
echo.
echo   AegisScan
echo   ---------
echo     1   Scan this project folder only
echo     2   Scan any folder on this PC
echo     3   Share through a free Cloudflare tunnel
echo     Q   Quit
echo.
choice /c 123Q /n /m "Choose 1, 2, 3 or Q: "
if errorlevel 4 exit /b 0
set "FROM_MENU=1"
if errorlevel 3 (set "MODE=share") else if errorlevel 2 (set "MODE=any") else (set "MODE=local")

:have_mode
if "%MODE%"=="share" goto do_share

rem ---- options for local and any ----
if "%MODE%"=="any" set "AEGISSCAN_ALLOW_ANY_PATH=1"
set "REBUILD=0"
set "PORT=8000"
:args
if "%~1"=="" goto args_done
if /i "%~1"=="--rebuild" (
    set "REBUILD=1"
    shift
    goto args
)
if /i "%~1"=="--allow-any" (
    set "AEGISSCAN_ALLOW_ANY_PATH=1"
    shift
    goto args
)
if /i "%~1"=="--allow" (
    if "%~2"=="" (
        echo [error] --allow needs a folder path.
        exit /b 1
    )
    if defined AEGISSCAN_ALLOWED_ROOTS (
        set "AEGISSCAN_ALLOWED_ROOTS=%AEGISSCAN_ALLOWED_ROOTS%;%~2"
    ) else (
        set "AEGISSCAN_ALLOWED_ROOTS=%~2"
    )
    shift
    shift
    goto args
)
set "PORT=%~1"
shift
goto args
:args_done

rem Prefer the project's virtual environment when there is one. The interpreter is called
rem directly because activate.bat can carry a stale hard-coded path.
set "PY=python"
if exist ".venv\Scripts\python.exe" set "PY=.venv\Scripts\python.exe"

rem ---- UI build ----
if not exist "scanner\server\dist\index.html" set "REBUILD=1"
if "%REBUILD%"=="1" (
    where node >nul 2>&1
    if errorlevel 1 (
        echo [warn] Node.js was not found, so the UI cannot be built. Install Node 22 or newer.
        echo        The server will start with its basic fallback page.
        goto start_server
    )
    pushd ui
    if not exist "node_modules\vite\bin\vite.js" (
        echo Installing UI dependencies...
        call npm ci
        if errorlevel 1 (
            echo [error] npm ci failed.
            popd
            exit /b 1
        )
    )
    echo Building the UI...
    node node_modules\vite\bin\vite.js build
    if errorlevel 1 (
        echo [error] UI build failed.
        popd
        exit /b 1
    )
    popd
)

:start_server
if not "%MODE%"=="any" goto launch

rem A server left over from an earlier run would keep answering with the old settings.
powershell -NoProfile -Command "$p=%PORT%; Get-NetTCPConnection -LocalPort $p -State Listen -ErrorAction SilentlyContinue | ForEach-Object { $w=Get-CimInstance Win32_Process -Filter ('ProcessId='+$_.OwningProcess); if ($w.CommandLine -match 'main\.py\s+--server') { Write-Host ('Stopping the previous AegisScan (process '+$w.ProcessId+')...'); Stop-Process -Id $w.ProcessId -Force } }; Start-Sleep -Milliseconds 800"

rem Open the browser a few seconds after the server starts.
start "" /b cmd /c "timeout /t 5 /nobreak >nul & start http://localhost:%PORT%/dashboard"

:launch
echo.
echo Starting AegisScan on http://localhost:%PORT%  (Ctrl+C to stop)
if "%AEGISSCAN_ALLOW_ANY_PATH%"=="1" (echo WARNING: any folder on this machine can be scanned.) else if defined AEGISSCAN_ALLOWED_ROOTS (echo Extra scan roots: !AEGISSCAN_ALLOWED_ROOTS!) else (echo Scans are limited to this project folder. Use "aegisscan.bat any" or --allow "folder".)
"%PY%" main.py --server --port %PORT%
goto finish

:do_share
rem Everything after the mode word goes to the tunnel script. (%* ignores shift, so collect by hand.)
set "REST="
:collect
if "%~1"=="" goto collected
set "REST=!REST! %1"
shift
goto collect
:collected
if not exist "deploy\tunnel\start-tunnel.ps1" (
    echo [error] deploy\tunnel\start-tunnel.ps1 was not found.
    exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "deploy\tunnel\start-tunnel.ps1" !REST!

:finish
rem Keep the window open when it was started by a double-click, so a message is not lost.
if "%FROM_MENU%"=="1" goto wait_key
if "%MODE%"=="local" goto end
:wait_key
echo.
echo AegisScan has stopped. Press any key to close this window.
pause >nul
:end
endlocal
