#!/usr/bin/env bash
set -eo pipefail

# ==============================================================================
#  s3nomi Test Server Launcher
#  Spawns an isolated local s3nomi daemon with local devnet Autonomi nodes
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
if [[ -n "${S3NOMI_DIR:-}" && -d "${S3NOMI_DIR}" ]]; then
    S3NOMI_ROOT="$(cd "${S3NOMI_DIR}" && pwd)"
elif [[ -d "$PROJECT_ROOT/../s3nomi" ]]; then
    S3NOMI_ROOT="$(cd "$PROJECT_ROOT/../s3nomi" && pwd)"
else
    S3NOMI_ROOT="$PROJECT_ROOT/../s3nomi"
fi

PORT="${1:-8080}"
TENANT="${2:-test-tenant}"
BUCKET="${3:-test-bucket}"
QUOTA_GB="${4:-50}"

if ! [[ "$PORT" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then
    echo "Error: PORT must be a valid TCP port (1-65535), got '$PORT'" >&2
    exit 1
fi
if ! [[ "$TENANT" =~ ^[A-Za-z0-9._-]{1,63}$ ]] || [[ "$TENANT" == -* ]] || [[ "$TENANT" == "." ]] || [[ "$TENANT" == *".."* ]] || [[ "$TENANT" == "__batch__" ]] || [[ "$TENANT" == "__system__" ]] || [[ "$TENANT" == "__autonomi_batch__" ]]; then
    echo "Error: TENANT must be 1-63 ASCII alphanumeric/dot/underscore/hyphen chars (not starting with '-', '.', '..', or reserved): '$TENANT'" >&2
    exit 1
fi
if ! [[ "$BUCKET" =~ ^[A-Za-z0-9._-]{1,63}$ ]] || [[ "$BUCKET" == "." ]] || [[ "$BUCKET" == *".."* ]] || [[ "$BUCKET" == "__batch__" ]] || [[ "$BUCKET" == "__system__" ]]; then
    echo "Error: BUCKET must be a valid s3nomi bucket name (1-63 alphanumeric/dot/underscore/hyphen chars, not '.', '..', or reserved), got '$BUCKET'" >&2
    exit 1
fi
if ! [[ "$QUOTA_GB" =~ ^[1-9][0-9]*$ ]]; then
    echo "Error: QUOTA_GB must be a positive integer, got '$QUOTA_GB'" >&2
    exit 1
fi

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

umask 077

terminate_tree() {
    local pid="$1"
    if [[ -z "$pid" ]]; then
        return 0
    fi
    local children
    children=$(pgrep -P "$pid" 2>/dev/null || true)
    for child in $children; do
        terminate_tree "$child"
    done
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
    fi
}

force_kill_tree() {
    local pid="$1"
    if [[ -z "$pid" ]]; then
        return 0
    fi
    local children
    children=$(pgrep -P "$pid" 2>/dev/null || true)
    for child in $children; do
        force_kill_tree "$child"
    done
    if kill -0 "$pid" 2>/dev/null; then
        kill -KILL "$pid" 2>/dev/null || true
    fi
}

cleanup_existing_dir() {
    local dir="$1"
    if [[ -L "$dir" ]]; then
        echo "Security error: refusing to follow symlink at $dir" >&2
        exit 1
    fi
    if [[ -f "$dir/server.pid" && ! -L "$dir/server.pid" ]]; then
        local old_pid
        old_pid=$(cat "$dir/server.pid" 2>/dev/null || true)
        if [[ -n "$old_pid" ]] && kill -0 "$old_pid" 2>/dev/null; then
            terminate_tree "$old_pid"
            for _ in {1..30}; do
                if ! kill -0 "$old_pid" 2>/dev/null; then
                    break
                fi
                sleep 0.1
            done
            force_kill_tree "$old_pid"
        fi
    fi
    if [[ -d "$dir" ]]; then
        local db_pids
        db_pids=$(pgrep -f -- "$dir/s3nomi.db" 2>/dev/null || true)
        for p in $db_pids; do
            terminate_tree "$p"
            force_kill_tree "$p"
        done
        rm -rf "$dir"
    fi
}

RUN_DIR="/tmp/s3nomi_srv_${PORT}"
cleanup_existing_dir "$RUN_DIR"

mkdir -p "$RUN_DIR/spool"
chmod 700 "$RUN_DIR" "$RUN_DIR/spool"

DB_PATH="$RUN_DIR/s3nomi.db"
SPOOL_DIR="$RUN_DIR/spool"
SERVER_LOG="$RUN_DIR/server.log"
PID_FILE="$RUN_DIR/server.pid"
ENV_FILE="$RUN_DIR/credentials.env"

echo "=== Provisioning Test Tenant on port $PORT ==="
ONBOARD_OUT=$("$ONBOARD_BIN" --db "$DB_PATH" --tenant "$TENANT" --bucket "$BUCKET" --quota-gb "$QUOTA_GB")

ACCESS_KEY=$(echo "$ONBOARD_OUT" | sed -n 's/.*export AWS_ACCESS_KEY_ID="\([^"]*\)".*/\1/p' | head -n 1)
if [[ -z "$ACCESS_KEY" ]]; then
    ACCESS_KEY=$(echo "$ONBOARD_OUT" | awk -F': ' '/Access Key ID/ {print $2}' | tr -d '[:space:]')
fi
SECRET_KEY=$(echo "$ONBOARD_OUT" | sed -n 's/.*export AWS_SECRET_ACCESS_KEY="\([^"]*\)".*/\1/p' | head -n 1)
if [[ -z "$SECRET_KEY" ]]; then
    SECRET_KEY=$(echo "$ONBOARD_OUT" | awk -F': ' '/Secret Key/ {print $2}' | tr -d '[:space:]')
fi

if [[ -z "$ACCESS_KEY" || -z "$SECRET_KEY" ]]; then
    echo "Error: Failed to parse AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY from onboard output." >&2
    exit 1
fi

escape_dq() {
    local val="$1"
    val="${val//\\/\\\\}"
    val="${val//\"/\\\"}"
    val="${val//\$/\\\$}"
    val="${val//\`/\\\`}"
    printf '%s' "$val"
}

cat <<EOF > "$ENV_FILE"
export AWS_ACCESS_KEY_ID="$(escape_dq "$ACCESS_KEY")"
export AWS_SECRET_ACCESS_KEY="$(escape_dq "$SECRET_KEY")"
export AWS_ENDPOINT_URL="http://127.0.0.1:${PORT}"
export AWS_DEFAULT_REGION="eu-north-1"
export S3NOMI_TEST_BUCKET="$(escape_dq "$BUCKET")"
export S3NOMI_TEST_TENANT="$(escape_dq "$TENANT")"
EOF
chmod 600 "$ENV_FILE"

echo "Credentials saved to $ENV_FILE"
echo "Starting s3nomi server (logging to $SERVER_LOG)..."

: > "$SERVER_LOG"
chmod 600 "$SERVER_LOG"

S3NOMI_DEVNET_ALLOW_IMMEDIATE_SHARES="${S3NOMI_DEVNET_ALLOW_IMMEDIATE_SHARES:-1}" nohup "$S3NOMI_BIN" \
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
chmod 600 "$PID_FILE"

# Wait for server health
START_WAIT=$(date +%s)
HEALTHY=false
while [[ $(($(date +%s) - START_WAIT)) -lt 30 ]]; do
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then
        echo "Error: s3nomi exited prematurely. Check $SERVER_LOG"
        cat "$SERVER_LOG"
        terminate_tree "$SERVER_PID"
        force_kill_tree "$SERVER_PID"
        exit 1
    fi
    METRICS_CURL_ARGS=(-s)
    if [[ -n "${S3NOMI_METRICS_TOKEN:-}" ]]; then
        METRICS_CURL_ARGS+=(-H "Authorization: Bearer ${S3NOMI_METRICS_TOKEN}")
    fi
    if curl "${METRICS_CURL_ARGS[@]}" "http://127.0.0.1:${PORT}/metrics" | grep -qE "s3nomi_spool_max_bytes|# Unauthorized: Invalid or missing metrics token"; then
        HEALTHY=true
        break
    fi
    sleep 0.2
done

if [[ "$HEALTHY" = false ]]; then
    echo "Error: Server failed health check within 30 seconds."
    terminate_tree "$SERVER_PID"
    force_kill_tree "$SERVER_PID"
    rm -f "$PID_FILE"
    exit 1
fi

echo "============================================================"
echo " s3nomi test daemon is HEALTHY on port $PORT (PID $SERVER_PID)"
echo " To load credentials in shell: source $ENV_FILE"
echo " To stop server: kill $SERVER_PID && rm -rf $RUN_DIR"
echo "============================================================"
