#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
python3 --version
command -v tshark >/dev/null || {
  echo "TShark not found. On Debian/Ubuntu: sudo apt install tshark" >&2
  exit 1
}
command -v whsniff >/dev/null || {
  echo "whsniff not found. Install Nordic sniffer tools or pass --whsniff PATH." >&2
  exit 1
}
python3 -m py_compile backend/capture.py
echo "Capture supervisor checks passed."
echo "Run: python3 backend/capture.py --channel 11"
