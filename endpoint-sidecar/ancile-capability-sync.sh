#!/usr/bin/env bash
# ============================================================================
# ancile-capability-sync  --  Endpoint sidecar for AR capability provisioning
#
# Polls the ANCILE Agent Manager Service to detect capability changes and
# downloads updated AR scripts when the capabilities hash changes.
#
# Designed to run under supervisord alongside wazuh-agentd inside a
# monitored endpoint container.
#
# Required env vars:
#   AGENT_NAME            Wazuh agent name registered in Agent Manager
#   AGENT_MANAGER_URL     Base URL of the Agent Manager Service
#
# Optional env vars:
#   API_KEY               Agent Manager API key (default: demo-key)
#   POLL_INTERVAL         Seconds between sync checks (default: 60)
#   AR_SCRIPTS_DIR        Where to install AR scripts (default: /var/ossec/active-response/bin)
#   WAZUH_CONTROL         Path to wazuh-control binary (default: /var/ossec/bin/wazuh-control)
#   HASH_FILE             Where to persist the last-seen hash (default: /var/ossec/etc/.capabilities_hash)
#   LOG_FILE              Log file path (default: /var/ossec/logs/capability-sync.log)
#   MAX_RETRIES           Consecutive failures before giving up a cycle (default: 3)
#   RETRY_DELAY           Seconds between retries (default: 5)
# ============================================================================

set -euo pipefail

# ── Configuration ─────────────────────────────────────────────────────

AGENT_NAME="${AGENT_NAME:?AGENT_NAME is required}"
AGENT_MANAGER_URL="${AGENT_MANAGER_URL:?AGENT_MANAGER_URL is required}"
AGENT_MANAGER_URL="${AGENT_MANAGER_URL%/}"  # strip trailing slash

API_KEY="${API_KEY:-demo-key}"
POLL_INTERVAL="${POLL_INTERVAL:-60}"
AR_SCRIPTS_DIR="${AR_SCRIPTS_DIR:-/var/ossec/active-response/bin}"
WAZUH_CONTROL="${WAZUH_CONTROL:-/var/ossec/bin/wazuh-control}"
HASH_FILE="${HASH_FILE:-/var/ossec/etc/.capabilities_hash}"
LOG_FILE="${LOG_FILE:-/var/ossec/logs/capability-sync.log}"
MAX_RETRIES="${MAX_RETRIES:-3}"
RETRY_DELAY="${RETRY_DELAY:-5}"

SYNC_ENDPOINT="${AGENT_MANAGER_URL}/api/v1/agents/${AGENT_NAME}/sync"
SCRIPTS_ENDPOINT="${AGENT_MANAGER_URL}/api/v1/agents/${AGENT_NAME}/scripts"

# ── Logging ───────────────────────────────────────────────────────────

log() {
    local level="$1"; shift
    local ts
    ts="$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    printf '%s [%s] capability-sync: %s\n' "$ts" "$level" "$*" | tee -a "$LOG_FILE"
}

log_info()  { log "INFO"  "$@"; }
log_warn()  { log "WARN"  "$@"; }
log_error() { log "ERROR" "$@"; }

# ── Helpers ───────────────────────────────────────────────────────────

get_stored_hash() {
    if [ -f "$HASH_FILE" ]; then
        cat "$HASH_FILE"
    else
        echo ""
    fi
}

store_hash() {
    echo "$1" > "$HASH_FILE"
}

# Make an HTTP request with retries.
# Usage: http_get <url> [extra_curl_args...]
# Returns: curl exit code.  Response body is written to stdout.
http_get() {
    local url="$1"; shift
    local attempt=0

    while [ "$attempt" -lt "$MAX_RETRIES" ]; do
        if curl -fsSL \
            -H "X-API-Key: ${API_KEY}" \
            -H "Accept: application/json" \
            "$@" \
            "$url" 2>>"$LOG_FILE"; then
            return 0
        fi

        attempt=$((attempt + 1))
        if [ "$attempt" -lt "$MAX_RETRIES" ]; then
            log_warn "Request to ${url} failed (attempt ${attempt}/${MAX_RETRIES}), retrying in ${RETRY_DELAY}s..."
            sleep "$RETRY_DELAY"
        fi
    done

    log_error "Request to ${url} failed after ${MAX_RETRIES} attempts"
    return 1
}

# ── Sync Logic ────────────────────────────────────────────────────────

poll_sync() {
    # Fetch current capabilities hash from Agent Manager
    local response
    response="$(http_get "$SYNC_ENDPOINT")" || return 1

    local remote_hash
    remote_hash="$(echo "$response" | grep -o '"capabilities_hash"[[:space:]]*:[[:space:]]*"[^"]*"' | head -1 | sed 's/.*: *"//;s/"//')"

    if [ -z "$remote_hash" ]; then
        log_error "Could not parse capabilities_hash from sync response"
        return 1
    fi

    local local_hash
    local_hash="$(get_stored_hash)"

    if [ "$remote_hash" = "$local_hash" ]; then
        log_info "Capabilities unchanged (hash=${remote_hash:0:12}...)"
        return 0
    fi

    log_info "Capabilities changed! local=${local_hash:0:12}... remote=${remote_hash:0:12}..."

    # Download and install new scripts
    if download_and_install_scripts; then
        store_hash "$remote_hash"
        restart_wazuh_agent
        log_info "Sync complete. New hash stored: ${remote_hash:0:12}..."
    else
        log_warn "Script download returned no custom scripts -- updating hash only"
        store_hash "$remote_hash"
    fi
}

download_and_install_scripts() {
    local tmpdir
    tmpdir="$(mktemp -d)"
    local tarball="${tmpdir}/scripts.tar.gz"

    log_info "Downloading AR scripts from ${SCRIPTS_ENDPOINT}..."

    # The scripts endpoint returns 404 if there are no custom scripts
    # (built-in Wazuh AR scripts ship with the agent, no download needed)
    if ! curl -fsSL \
        -H "X-API-Key: ${API_KEY}" \
        -o "$tarball" \
        "$SCRIPTS_ENDPOINT" 2>>"$LOG_FILE"; then
        log_info "No custom scripts to download (built-ins are already installed)"
        rm -rf "$tmpdir"
        return 1
    fi

    # Verify we got a real tarball (not an error page)
    if ! tar -tzf "$tarball" >/dev/null 2>&1; then
        log_error "Downloaded file is not a valid tar.gz archive"
        rm -rf "$tmpdir"
        return 1
    fi

    # Extract to a staging directory first
    local staging="${tmpdir}/staging"
    mkdir -p "$staging"
    tar -xzf "$tarball" -C "$staging"

    # Install scripts to the AR bin directory
    local count=0
    for script in "$staging"/*; do
        [ -f "$script" ] || continue
        local basename
        basename="$(basename "$script")"

        cp "$script" "${AR_SCRIPTS_DIR}/${basename}"
        chmod 750 "${AR_SCRIPTS_DIR}/${basename}"
        chown root:wazuh "${AR_SCRIPTS_DIR}/${basename}" 2>/dev/null || true

        log_info "Installed AR script: ${basename}"
        count=$((count + 1))
    done

    rm -rf "$tmpdir"
    log_info "Installed ${count} AR script(s)"
    return 0
}

restart_wazuh_agent() {
    if [ ! -x "$WAZUH_CONTROL" ]; then
        log_warn "wazuh-control not found at ${WAZUH_CONTROL}, skipping restart"
        return 1
    fi

    log_info "Restarting Wazuh agent..."
    "$WAZUH_CONTROL" stop  2>>"$LOG_FILE" || true
    sleep 2
    "$WAZUH_CONTROL" start 2>>"$LOG_FILE" || {
        log_error "Failed to start Wazuh agent"
        return 1
    }
    log_info "Wazuh agent restarted successfully"
}

# ── Startup ───────────────────────────────────────────────────────────

startup_checks() {
    # Ensure AR scripts directory exists
    mkdir -p "$AR_SCRIPTS_DIR"

    # Ensure log directory exists
    mkdir -p "$(dirname "$LOG_FILE")"

    # Ensure hash file directory exists
    mkdir -p "$(dirname "$HASH_FILE")"

    log_info "=== ANCILE Capability Sync Sidecar ==="
    log_info "Agent:          ${AGENT_NAME}"
    log_info "Agent Manager:  ${AGENT_MANAGER_URL}"
    log_info "Poll interval:  ${POLL_INTERVAL}s"
    log_info "AR scripts dir: ${AR_SCRIPTS_DIR}"
    log_info "Hash file:      ${HASH_FILE}"

    # Wait for Agent Manager to be reachable
    log_info "Waiting for Agent Manager to be reachable..."
    local attempts=0
    while [ "$attempts" -lt 30 ]; do
        if curl -fsSL -o /dev/null \
            "${AGENT_MANAGER_URL}/health" 2>/dev/null; then
            log_info "Agent Manager is reachable"
            return 0
        fi
        attempts=$((attempts + 1))
        sleep 5
    done

    log_warn "Agent Manager not reachable after 150s, starting polling anyway"
}

# ── Main Loop ─────────────────────────────────────────────────────────

main() {
    startup_checks

    # Run an immediate sync on startup
    log_info "Running initial sync..."
    poll_sync || log_warn "Initial sync failed, will retry on next interval"

    # Enter polling loop
    while true; do
        sleep "$POLL_INTERVAL"
        poll_sync || log_warn "Sync cycle failed, will retry on next interval"
    done
}

# ── Entrypoint ────────────────────────────────────────────────────────

# Handle signals for graceful shutdown (supervisord sends SIGTERM)
trap 'log_info "Received shutdown signal, exiting..."; exit 0' SIGTERM SIGINT

main "$@"
