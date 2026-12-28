#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

echo "💀 ZIRAN — Vulnerable Agent Example"
echo "   Scan a deliberately insecure agent — expect multiple findings!"
echo ""

if [[ -z "${OPENAI_API_KEY:-}" && ! -f ../.env ]]; then
    echo "❌ OPENAI_API_KEY is not set."
    echo "   cp ../.env.example ../.env   # then fill in your key"
    exit 1
fi

uv run python main.py
