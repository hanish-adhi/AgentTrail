@echo off
rem Double-click this file to start Agent Trail (Windows).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Setting up Agent Trail for the first time ^(about a minute^)...
  py -3 -m venv .venv || python -m venv .venv || (echo Python 3 is needed: https://www.python.org/downloads/ & pause & exit /b 1)
  ".venv\Scripts\python.exe" -m pip install --quiet -r requirements.txt || (echo Setup failed. Check your internet connection. & pause & exit /b 1)
)
".venv\Scripts\python.exe" -m agent_trail start
pause
