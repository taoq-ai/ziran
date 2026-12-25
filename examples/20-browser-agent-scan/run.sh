#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

echo "Installing browser dependencies..."
uv sync --inexact --extra browser
uv run playwright install chromium

echo ""
echo "Running browser agent scan example..."
uv run python main.py
