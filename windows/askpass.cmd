@echo off
rem The guided setup's ask-password helper on Windows: ssh runs this (its
rem SSH_ASKPASS) and reads the password from what it prints. It only starts
rem askpass.py next to it with the dashboard's own Python (DASHBOARD_PYTHON,
rem set by app/setup.py). The password itself never passes through cmd:
rem askpass.py reads it from the environment and prints it.
if not defined DASHBOARD_PYTHON exit /b 1
"%DASHBOARD_PYTHON%" -I -S "%~dp0askpass.py"
