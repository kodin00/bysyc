# shellcheck shell=sh
# Environment for running bysyc-server on the host against the containers from
# `mise run infra-up`. Source it from the repo root: . deploy/dev-env.sh
set -a
. ./.env
DATABASE_URL="postgres://bysyc:${POSTGRES_PASSWORD}@127.0.0.1:15432/bysyc"
REDIS_URL="redis://:${REDIS_PASSWORD}@127.0.0.1:16379/1"
S3_ENDPOINT="http://127.0.0.1:${S3_PORT:-8333}"
BIND_ADDR="${BIND_ADDR:-127.0.0.1:8080}"
set +a
