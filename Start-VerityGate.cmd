@echo off
setlocal DisableDelayedExpansion
pushd "%~dp0"
if errorlevel 1 exit /b 1
if defined VERITYGATE_PYTHON goto override
if defined PYTHON goto legacy
py -3.12 -c "import sys; sys.exit(sys.version_info[:2] != (3,12))" >nul 2>&1
if errorlevel 1 goto path_python
py -3.12 -m scripts.launch %*
goto finish
:path_python
python -c "import sys; sys.exit(sys.version_info[:2] != (3,12))" >nul 2>&1
if errorlevel 1 goto no_python
python -m scripts.launch %*
goto finish
:override
"%VERITYGATE_PYTHON%" -m scripts.launch %*
goto finish
:legacy
"%PYTHON%" -m scripts.launch %*
goto finish
:no_python
echo [veritygate] Python 3.12 is required; install it or set VERITYGATE_PYTHON.
cmd /c exit 1
:finish
set "VERITYGATE_EXIT=%errorlevel%"
popd
if "%VERITYGATE_EXIT%"=="0" exit /b 0
if "%VERITYGATE_EXIT%"=="130" exit /b 130
if not "%VERITYGATE_NO_PAUSE%"=="1" pause
exit /b %VERITYGATE_EXIT%
