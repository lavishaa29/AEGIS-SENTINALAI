@echo off
title Stop loop.vbs CPU Load
echo Stopping all wscript.exe (loop.vbs) processes...
taskkill /F /IM wscript.exe /T 2>nul
taskkill /F /IM cscript.exe /T 2>nul
echo All loop.vbs load processes terminated!
timeout /t 2 >nul
