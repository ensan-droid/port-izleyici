@echo off
cd /d "%~dp0"
start "" http://localhost/
node server.js
pause
