#!/usr/bin/env bash
# Tests the SQL Server connector against a real server, in a container on this computer that is removed afterwards.
# Usage: ./scripts/test-sql-server.sh <docker context> [port]
# The context has to be named, so that this never runs on a server that somebody else uses.
set -euo pipefail

CONTEXT="${1:?Name the Docker context to use, such as: ./scripts/test-sql-server.sh default}"
PORT="${2:-14333}"
NAME="riffle-test-sql-server-$PORT"
PASSWORD="Made-up-$RANDOM-$RANDOM!"
docker() { command docker --context "$CONTEXT" "$@"; }

case "$(docker context inspect "$CONTEXT" --format '{{.Endpoints.docker.Host}}')" in
  unix://*|npipe://*) ;;
  *) echo "The context '$CONTEXT' is on another computer. Use one on this computer." >&2; exit 1 ;;
esac

# SQL Server is made for Intel only. Azure SQL Edge is the same engine for ARM, such as a Mac.
case "$(docker info --format '{{.Architecture}}')" in
  aarch64|arm64) IMAGE="mcr.microsoft.com/azure-sql-edge:latest" ;;
  *) IMAGE="mcr.microsoft.com/mssql/server:2022-latest" ;;
esac

echo "Starting $IMAGE. By running this you accept Microsoft's licence for it."
docker run -d --rm --name "$NAME" --memory 3g -e ACCEPT_EULA=Y -e MSSQL_SA_PASSWORD="$PASSWORD" -p "127.0.0.1:$PORT:1433" "$IMAGE" > /dev/null
trap 'docker stop "$NAME" > /dev/null' EXIT
for _ in $(seq 1 60); do
  if docker logs "$NAME" 2>&1 | grep "Recovery is complete" > /dev/null; then break; fi
  sleep 2
done

cd "$(dirname "$0")/.."
RIFFLE_TEST_SQLSERVER_PORT="$PORT" RIFFLE_TEST_SQLSERVER_PASSWORD="$PASSWORD" dotnet test tests/Riffle.Tests/Riffle.Tests.csproj --nologo --filter "FullyQualifiedName~SqlServerLiveTests"
