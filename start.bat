@echo off
REM Windows double-click launcher for TokIntel.
REM Sets up its own virtual environment and dependencies on first run.
cd /d "%~dp0"

if not exist "venv\Scripts\python.exe" (
    echo First run - setting up a local Python environment...
    python -m venv venv
    if not exist "venv\Scripts\python.exe" (
        echo.
        echo Could not create the Python environment.
        echo Install Python 3.11+ from https://www.python.org/downloads/
        echo and tick "Add Python to PATH" during setup, then run this again.
        pause
        exit /b 1
    )
)

REM Install pinned dependencies when any is missing or not at its pinned version,
REM so a changed pin (such as a security bump) reaches an existing venv.
venv\Scripts\python.exe -c "import importlib.metadata as m,sys;pins=[l.split('#')[0].strip().split('==') for l in open('requirements.txt')];sys.exit(0 if all(m.version(n)==v for n,v in (p for p in pins if len(p)==2)) else 1)" 2>nul || venv\Scripts\python.exe -m pip install -q -r requirements.txt

venv\Scripts\python.exe tiktok_ui.py %*
pause
