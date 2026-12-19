#!/usr/bin/env bash
# Starts the toolkit and LabForge on this computer:  ./start.sh
#   --docker   with Docker            --local   without Docker (needs Python 3.11+ and Node 22.18+)
# With neither, Docker is used when it is running. Ctrl-C stops what this script started, and nothing else.
set -euo pipefail
cd "$(dirname "$0")"
port=${F5_PORT:-3000} api=${F5_API_PORT:-8005} how=${1:-}

say() { printf '\n%s\n' "$*"; }
stop() { printf 'Cannot start: %s\n' "$*" >&2; exit 1; }
busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

case "$how" in ''|--docker|--local) ;; *) sed -n '2,4p' "$0" | cut -c3-; exit 2 ;; esac
if [ -z "$how" ]; then
  if docker compose version >/dev/null 2>&1 && docker info >/dev/null 2>&1; then how=--docker; else how=--local; fi
fi

if [ "$how" = --docker ]; then
  if [ "$port" != 3000 ] || [ "$api" != 8005 ]; then stop "F5_PORT and F5_API_PORT work with --local only. With Docker, change the ports in docker-compose.yml."; fi
  say "Starting with Docker. Open http://localhost:3000 when it is ready; Ctrl-C stops it."
  exec docker compose up --build
fi

command -v node >/dev/null || stop "Node is not installed. Get version 24 from https://nodejs.org, or start Docker and try again."
node -e 'const [a, b] = process.versions.node.split(".").map(Number); process.exit(a > 22 || (a === 22 && b >= 18) ? 0 : 1)' || stop "Node $(node -v) is too old. Version 22.18 or later is needed."
python=
for p in python3.14 python3.13 python3.12 python3.11 python3; do
  if command -v "$p" >/dev/null && "$p" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then python=$p; break; fi
done
[ -n "$python" ] || stop "Python 3.11 or later is not installed. Get it from https://www.python.org, or start Docker and try again."
for p in "$port" "$api"; do if busy "$p"; then stop "port $p is already in use. Stop what runs there, or choose others: F5_PORT=3001 F5_API_PORT=8006 ./start.sh"; fi; done

say "Setting up the backend…"
[ -x backend/.venv/bin/python ] || "$python" -m venv backend/.venv
backend/.venv/bin/python -m pip install --quiet --disable-pip-version-check -r backend/requirements.txt
[ -f backend/.env ] || cp backend/.env.example backend/.env

say "Setting up the pages (the first time takes a few minutes)…"
# npm only runs when the list of packages changed.
if ! cmp -s frontend/package-lock.json frontend/node_modules/.f5-lock; then
  (cd frontend && npm ci --no-audit --no-fund --loglevel=error)
  cp frontend/package-lock.json frontend/node_modules/.f5-lock
fi
(
  cd frontend
  # The browser looks for the backend on port 8005 unless the pages are built with another address.
  if [ "$api" != 8005 ]; then export NEXT_PUBLIC_API_BASE="http://localhost:$api"; fi
  npm run --silent build
)

pids=()
cleanup() { trap - EXIT INT TERM; for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
(cd backend && exec .venv/bin/python -m uvicorn main:app --env-file .env --host 127.0.0.1 --port "$api" --log-level warning) & pids+=($!)
(cd frontend && exec node node_modules/next/dist/bin/next start -p "$port" -H localhost >/dev/null) & pids+=($!)

for _ in $(seq 60); do
  for p in "${pids[@]}"; do kill -0 "$p" 2>/dev/null || stop "one of the two programs ended; see above."; done
  if busy "$port" && busy "$api"; then say "Ready: http://localhost:$port   (Ctrl-C stops it)"; break; fi
  sleep 0.5
done
# Ends when either program ends. (macOS has an old bash without "wait -n".)
while kill -0 "${pids[0]}" 2>/dev/null && kill -0 "${pids[1]}" 2>/dev/null; do sleep 1; done
