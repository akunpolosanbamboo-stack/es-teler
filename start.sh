#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
echo "=== Craftland Control Center (VPS / Termux) ==="
echo "Login: admin / craftland123"
echo "URL:   http://127.0.0.1:8765"
exec python3 ui_server.py --host 0.0.0.0 --port 8765 --no-browser
