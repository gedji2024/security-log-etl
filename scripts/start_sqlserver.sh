#!/usr/bin/env bash
# Start SQL Server 2022 Developer Edition in Docker, with a random password kept in .env (not in git).
# Developer Edition is free for development and test only. Starting it accepts Microsoft's licence terms.
# Set MSSQL_SA_PASSWORD yourself to use another server: this script then does nothing.
set -euo pipefail
cd "$(dirname "$0")/.."
DOCKER=${DOCKER:-docker}
IMAGE=mcr.microsoft.com/mssql/server@sha256:aa8b3d8c1fcfbc2613c30c9f47df4cdb83cca7d1af3793809be23d9268dc8aff

if [ -n "${MSSQL_SA_PASSWORD:-}" ]; then echo "using the server given by the environment"; exit 0; fi
if [ ! -f .env ]; then
  (umask 077; echo "MSSQL_SA_PASSWORD=Dev-$(openssl rand -hex 12)-aA1" > .env)
fi
if ! $DOCKER start seclog-mssql >/dev/null 2>&1; then
  $DOCKER run -d --name seclog-mssql ${DOCKER_NETWORK:--p 127.0.0.1:1433:1433} --env-file .env \
    -e ACCEPT_EULA=Y -e MSSQL_PID=Developer -e MSSQL_MEMORY_LIMIT_MB=4096 "$IMAGE" >/dev/null
fi
set -a; . ./.env; set +a
for _ in $(seq 60); do
  if .venv/bin/python -c "from securitylog.db import connect; connect('master')" 2>/dev/null; then
    echo "SQL Server is ready"; exit 0
  fi
  sleep 2
done
echo "SQL Server did not start. If the container was created with an older .env, run: make stop" >&2
exit 1
