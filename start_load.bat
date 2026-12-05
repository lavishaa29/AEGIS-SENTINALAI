@echo off
title SentinelPi High CPU Load Generator (loop.vbs)
echo ============================================================
echo  Launching loop.vbs CPU Stress Load (6 wscript.exe workers)
echo  Watch your Raspberry Pi Dashboard jump to HIGH RISK!
echo  You can kill wscript.exe from the Raspberry Pi Dashboard
echo  or double-click stop_load.bat to stop.
echo ============================================================
for /L %%i in (1,1,6) do (
    start "" wscript.exe "%~dp0loop.vbs"
)
echo Load started! (6 x loop.vbs running in background)
timeout /t 3 >nul
