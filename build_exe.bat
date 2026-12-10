@echo off
REM ================================================================
REM  build_exe.bat — builds 25070725015_spa.exe on Windows with PyInstaller
REM  Double-click this file (or run it in Command Prompt) inside the
REM  folder that contains 25070725015_analyzer.py. Needs Python 3.9+ on PATH.
REM ================================================================

python -m pip install --upgrade pip
python -m pip install mysql-connector-python pyinstaller

REM --onefile  : a single .exe        --console : it is a terminal app
REM --collect-all : bundles mysql.connector's plugins/locales (needed or login fails in the exe)
python -m PyInstaller --onefile --console --name 25070725015_spa ^
    --collect-all mysql.connector ^
    25070725015_analyzer.py

echo.
echo Done. Your executable is in:  dist\25070725015_spa.exe
pause
