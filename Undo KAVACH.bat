@echo off
title Undo KAVACH
REM ==================================================================
REM  Undo KAVACH - just double-click this file.
REM  It asks Windows for administrator rights (KAVACH needs them to
REM  change Windows Firewall), then removes all KAVACH firewall rules
REM  (every rule whose name starts with KAVACH-).
REM
REM  HOW TO READ THIS FILE
REM  - Lines starting with REM are comments: Windows ignores them.
REM  - "@echo off" stops Windows printing every command on the screen.
REM  - %errorlevel% is the result of the last command: 0 = it worked.
REM  - %~f0 is the full path of THIS file; %~dp0 is the folder it is in.
REM ==================================================================

REM 1. Ask for administrator rights if we do not have them yet.
REM    "net session" only works for an administrator. If it fails
REM    (errorlevel is not 0), we start this same file again with
REM    "RunAs", which shows the Windows "Do you want to allow..." box,
REM    and then close this copy with "exit /b".
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

REM 2. Go to the KAVACH folder (the folder this file is in).
REM    An administrator window starts in C:\Windows\System32, so we must
REM    move to our own folder, or Python would not find main.py.
cd /d "%~dp0"

REM 3. Find Python and run KAVACH.
REM    "where py" checks if the Python launcher (py) is installed.
REM    If yes, run "py -3 main.py undo" (-3 means Python 3).
REM    If not, try the plain "python" command instead.
where py >nul 2>&1
if %errorlevel% equ 0 (
    py -3 main.py undo
    goto done
)
where python >nul 2>&1
if %errorlevel% equ 0 (
    python main.py undo
    goto done
)
REM Neither command was found: explain how to install Python.
echo.
echo   Python is not installed.
echo   Install it from https://www.python.org/downloads/
echo   and tick "Add python.exe to PATH" on the first screen.

:done
REM 4. Keep the window open so you can read the messages.
REM    "pause" waits until you press a key.
echo.
pause
