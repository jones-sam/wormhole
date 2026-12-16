@echo off
rem Runs wh.py, so that "wh" works as a command on Windows.
where py >nul 2>nul
if errorlevel 1 goto python
py -3 "%~dp0wh.py" %*
exit /b %errorlevel%
:python
python "%~dp0wh.py" %*
exit /b %errorlevel%
