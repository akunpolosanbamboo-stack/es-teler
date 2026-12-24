@echo off
title Craftland Control Center UI
cd /d %~dp0
python ui_server.py --host 127.0.0.1 --port 8765
pause
