#!/usr/bin/env bash
set -eo pipefail

# ==============================================================================
#  s3nomi Test Server Launcher
#  Spawns an isolated local S3nomi daemon with local devnet Autonomi nodes
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
S3NOMI_ROOT="$(cd "$PROJECT_ROOT/../s3nomi" && pwd)"

PORT="${1:-8080}"
TENANT="${2:-test-tenant}"
BUCKET="${3:-test-bucket}"
QUOTA_GB="${4:-50}"

ONBOARD_BIN="${ONBOARD_BIN:-$S3NOMI_ROOT/target/release/onboard}"
S3NOMI_BIN="${S3NOMI_BIN:-$S3NOMI_ROOT/target/release/s3nomi}"

# Fall back to debug if release binary is not compiled
if [[ ! -x "$ONBOARD_BIN" ]]; then
    ONBOARD_BIN="$S3NOMI_ROOT/target/debug/onboard"
fi
if [[ ! -x "$S3NOMI_BIN" ]]; then
    S3NOMI_BIN="$S3NOMI_ROOT/target/debug/s3nomi"
fi

if [[ ! -x "$ONBOARD_BIN" || ! -x "$S3NOMI_BIN" ]]; then
    echo "Error: s3nomi or onboard binary not found in $S3NOMI_ROOT/target/{release,debug}"
    echo "Please build s3nomi first: (cd $S3NOMI_ROOT && cargo build --release)"
    exit 1
fi

RUN_DIR="/tmp/s3nomi_test_${PORT}"
if [[ -f "$RUN_DIR/server.pid" ]]; then
    OLD_PID=$(cat "$RUN_DIR/server.pid" 2>/dev/null || true)
    if [[ -n "$OLD_PID" ]] && kill -0 "$OLD_PID" 2>/dev/null; then
        kill "$OLD_PID" 2>/dev/null || true
        for _ in {1..30}; do
            if ! kill -0 "$OLD_PID" 2>/dev/null; then
                break
            fi
            sleep 0.1
        done
        kill -9 "$OLD_PID" 2>/dev/null || true
    fi
fi
rm -rf "$RUN_DIR"
mkdir -p "$RUN_DIR/spool"

DB_PATH="$RUN_DIR/s3nomi.db"
SPOOL_DIR="$RUN_DIR/spool"
SERVER_LOG="$RUN_DIR/server.log"
PID_FILE="$RUN_DIR/server.pid"
ENV_FILE="$RUN_DIR/credentials.env"

echo "=== Provisioning Test Tenant on port $PORT ==="
ONBOARD_OUT=$("$ONBOARD_BIN" --db "$DB_PATH" --tenant "$TENANT" --bucket "$BUCKET" --quota-gb "$QUOTA_GB")

ACCESS_KEY=$(echo "$ONBOARD_OUT" | awk -F': ' '/Access Key ID/ {print $2}' | tr -d '[:space:]')
SECRET_KEY=$(echo "$ONBOARD_OUT" | awk -F': ' '/Secret Key/ {print $2}' | tr -d '[:space:]')

cat <<EOF > "$ENV_FILE"
export AWS_ACCESS_KEY_ID="$ACCESS_KEY"
export AWS_SECRET_ACCESS_KEY="$SECRET_KEY"
export AWS_ENDPOINT_URL="http://127.0.0.1:${PORT}"
export AWS_DEFAULT_REGION="us-east-1"
export S3NOMI_TEST_BUCKET="$BUCKET"
export S3NOMI_TEST_TENANT="$TENANT"
EOF

echo "Credentials saved to $ENV_FILE"
echo "Starting s3nomi server (logging to $SERVER_LOG)..."

nohup "$S3NOMI_BIN" \
    --bind "127.0.0.1:${PORT}" \
    --db "$DB_PATH" \
    --spool-dir "$SPOOL_DIR" \
    --max-spool-gb 50 \
    --upload-workers 4 \
    --download-workers 8 \
    --max-tenant-rps 10000 \
    --commit-batch-size 10 \
    --commit-window-ms 100 \
    --devnet </dev/null > "$SERVER_LOG" 2>&1 &

SERVER_PID=$!
disown "$SERVER_PID"
echo "$SERVER_PID" > "$PID_FILE"

# Wait for server health
START_WAIT=$(date +%s)
HEALTHY=false
while [[ $(($(date +%s) - START_WAIT)) -lt 30 ]]; do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        echo "Error: s3nomi exited prematurely. Check $SERVER_LOG"
        cat "$SERVER_LOG"
        exit 1
    fi
    if curl -s "http://127.0.0.1:${PORT}/metrics" | grep -q "s3nomi_spool_max_bytes"; then
        HEALTHY=true
        break
    fi
    sleep 0.2
done

if [[ "$HEALTHY" = false ]]; then
    echo "Error: Server failed health check within 30 seconds."
    kill "$SERVER_PID" 2>/dev/null || true
    exit 1
fi

echo "============================================================"
echo " s3nomi test daemon is HEALTHY on port $PORT (PID $SERVER_PID)"
echo " To load credentials in shell: source $ENV_FILE"
echo " To stop server: kill $SERVER_PID && rm -rf $RUN_DIR"
echo "============================================================"
