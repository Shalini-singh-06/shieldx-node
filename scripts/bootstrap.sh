#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ ! -f .env ]]; then
  cp .env.example .env
  echo "Created .env from .env.example (local-only defaults)."
else
  echo ".env already exists; leaving it unchanged."
fi

if ! command -v node >/dev/null 2>&1; then
  echo "Node.js 20.19+ is required." >&2
  exit 1
fi

npm install
npm run db:generate

echo
echo "Bootstrap complete."
echo "Start infrastructure:  docker compose up -d postgres redis"
echo "Run local services:    npm run dev"
