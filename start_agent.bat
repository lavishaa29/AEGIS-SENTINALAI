@echo off
title SentinelPi Hardware Monitor Agent
cd /d "%~dp0agent"
echo Starting SentinelPi Agent (will prompt for Administrator privileges)...
python agent.py
pause
