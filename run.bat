@echo off
setlocal

cd /d "%~dp0"

where python >nul 2>&1
if %errorlevel%==0 (
    python -m pip install -r requirements.txt -q
    python app.py
    goto :end
)

where py >nul 2>&1
if %errorlevel%==0 (
    py -m pip install -r requirements.txt -q
    py app.py
    goto :end
)

echo Python was not found.
echo Install Python 3.10+ from https://www.python.org/downloads/
echo Make sure to check "Add Python to PATH" during installation.
pause

:end
