# ANCILE Endpoint Capability Sync -- Setup Guide

This guide covers how to set up a **monitored endpoint container** with:

1. A **Wazuh agent** (ossec-agentd and friends)
2. The **ANCILE capability-sync sidecar** that polls the Agent Manager for AR capability changes
3. **supervisord** as the process manager to run both

---

## How It Works

```
                     +-----------------------+
                     |   Agent Manager API   |
                     |     (port 8004)       |
                     +-----------+-----------+
                          ^      |
                   poll   |      |  download
                   /sync  |      |  /scripts
                          |      v
               +----------+----------+
               |  Monitored Endpoint |
               |      Container      |
               |                     |
               |  supervisord        |
               |    |-- wazuh-agent  |
               |    |-- capability-  |
               |        sync.sh     |
               |                     |
               |  /var/ossec/        |
               |    active-response/ |
               |      bin/           |
               |        firewall-drop|  <-- built-in (ships with agent)
               |        host-deny    |  <-- built-in
               |        my-custom-ar |  <-- downloaded by sidecar
               +---------------------+
```

### Sync Loop

1. Sidecar calls `GET /api/v1/agents/{agent_name}/sync` on the Agent Manager
2. Response includes a `capabilities_hash` (SHA-256 of sorted capabilities list)
3. Sidecar compares this hash to its locally cached value in `/var/ossec/etc/.capabilities_hash`
4. **If unchanged** -- do nothing, sleep, repeat
5. **If changed**:
   - Download `GET /api/v1/agents/{agent_name}/scripts` (tar.gz of custom AR scripts)
   - Extract scripts to `/var/ossec/active-response/bin/`
   - Set permissions (`chmod 750`, `chown root:wazuh`)
   - Restart the Wazuh agent via `wazuh-control stop` / `wazuh-control start`
   - Store the new hash locally

---

## Prerequisites

On the endpoint container you need:

| Component | Purpose |
|-----------|---------|
| **Wazuh agent** | The agent daemon, AR execution engine (execd), log collector, syscheck |
| **supervisord** | Process manager to run wazuh-agent + sidecar |
| **curl** | HTTP client for API calls |
| **tar** | Extract script bundles |
| **ca-certificates** | TLS verification (if Agent Manager uses HTTPS) |

---

## Wazuh Agent Directory Structure

After installing the Wazuh agent, the following paths are relevant:

```
/var/ossec/
  bin/
    wazuh-control           # Start/stop/restart the agent
    wazuh-agentd            # Agent daemon (connects to Wazuh Manager)
    wazuh-execd             # Executes AR commands from the manager
    wazuh-syscheckd         # File integrity monitoring
    wazuh-logcollector      # Log collection
  etc/
    ossec.conf              # Agent configuration
    client.keys             # Agent registration keys (identity)
    shared/                 # Group config pushed from Wazuh Manager
  active-response/
    bin/                    # ** AR scripts directory **
      firewall-drop         # Built-in: iptables/netsh block
      host-deny             # Built-in: /etc/hosts.deny
      disable-account       # Built-in: disable OS user
      route-null            # Built-in: null-route IP
      restart-wazuh         # Built-in: restart agent
  logs/
    ossec.log               # Main agent log
    active-responses.log    # AR execution log
  queue/                    # Internal message queues
  var/                      # Runtime state (PIDs)
```

**Key insight**: When the Wazuh Manager triggers an Active Response, it sends a message to `wazuh-execd` on the agent. `execd` looks for the script in `/var/ossec/active-response/bin/` and runs it. If the script isn't there, the AR fails silently. That's why the sidecar exists -- to ensure custom scripts are present before the Manager tries to trigger them.

---

## Installation Steps

### 1. Install the Wazuh Agent

Follow [Wazuh agent installation](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/) for your platform, or use the Dockerfile example:

```dockerfile
ARG WAZUH_MANAGER_IP=192.168.11.2

RUN curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg \
    && echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
       > /etc/apt/sources.list.d/wazuh.list \
    && apt-get update \
    && WAZUH_MANAGER="${WAZUH_MANAGER_IP}" apt-get install -y wazuh-agent \
    && rm -rf /var/lib/apt/lists/*
```

The `WAZUH_MANAGER` env var during install sets the manager address in `/var/ossec/etc/ossec.conf` automatically.

### 2. Install supervisord

```bash
apt-get install -y supervisor
```

### 3. Install the sidecar script

```bash
# Copy the script
cp ancile-capability-sync.sh /opt/ancile/ancile-capability-sync.sh
chmod +x /opt/ancile/ancile-capability-sync.sh
```

### 4. Configure supervisord

Copy `supervisord.conf` to `/etc/supervisor/conf.d/ancile.conf`:

```bash
cp supervisord.conf /etc/supervisor/conf.d/ancile.conf
```

### 5. Set environment variables

The sidecar requires these environment variables at runtime:

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `AGENT_NAME` | **yes** | -- | Wazuh agent name as registered in Agent Manager |
| `AGENT_MANAGER_URL` | **yes** | -- | Base URL of Agent Manager (e.g. `http://agent-manager:8004`) |
| `API_KEY` | no | `demo-key` | Agent Manager API key |
| `POLL_INTERVAL` | no | `60` | Seconds between sync checks |
| `AR_SCRIPTS_DIR` | no | `/var/ossec/active-response/bin` | Where AR scripts are installed |
| `WAZUH_CONTROL` | no | `/var/ossec/bin/wazuh-control` | Path to wazuh-control |
| `HASH_FILE` | no | `/var/ossec/etc/.capabilities_hash` | Cached hash location |
| `LOG_FILE` | no | `/var/ossec/logs/capability-sync.log` | Sidecar log file |
| `MAX_RETRIES` | no | `3` | Retries per failed HTTP request |
| `RETRY_DELAY` | no | `5` | Seconds between retries |

### 6. Start supervisord

```bash
/usr/bin/supervisord -c /etc/supervisor/conf.d/ancile.conf
```

---

## Docker Compose Example

If your monitored endpoint is a container in docker-compose:

```yaml
services:
  api-gateway-nginx:
    build:
      context: ./endpoint-sidecar
      dockerfile: Dockerfile.endpoint-example
    environment:
      - AGENT_NAME=api-gateway-nginx
      - AGENT_MANAGER_URL=http://agent-manager:8004
      - API_KEY=${API_KEY:-demo-key}
      - POLL_INTERVAL=60
    depends_on:
      agent-manager:
        condition: service_healthy
```

---

## Hosting Custom AR Scripts

The Agent Manager serves custom scripts from a configurable directory
(default `/app/ar-scripts/`, controlled by `AR_SCRIPTS_DIR` env var).

### Directory layout

```
/app/ar-scripts/
  restart-container       # Single-file script matching capability name
  clear-db-cache          # Single-file script matching capability name
  my-custom-ar/           # Or a directory -- all files inside are bundled
    my-custom-ar
    helper-lib.py
```

Each file/directory name must match the capability name registered in the
Agent Manager inventory.

### Populating the scripts directory

**Option A -- Bind mount from host:**
```yaml
# docker-compose.yml
agent-manager:
  volumes:
    - ./my-ar-scripts:/app/ar-scripts:ro
```

**Option B -- Named volume (shared with CI/CD):**
```yaml
volumes:
  ar_scripts:

services:
  agent-manager:
    volumes:
      - ar_scripts:/app/ar-scripts
```

**Option C -- Bake into image:**
```dockerfile
# agent-manager-service/Dockerfile
COPY ar-scripts/ /app/ar-scripts/
```

Built-in Wazuh AR scripts (firewall-drop, host-deny, etc.) ship with the
agent package and do **not** need to be hosted here. The sidecar only
downloads custom scripts.

---

## What the ossec.conf / client.keys Files Do

### `/var/ossec/etc/ossec.conf`

The agent's main configuration file. Key sections:

```xml
<ossec_config>
  <!-- Where to find the Wazuh Manager -->
  <client>
    <server>
      <address>192.168.11.2</address>
      <port>1514</port>
      <protocol>tcp</protocol>
    </server>
  </client>

  <!-- Active Response: enabled by default, execd runs AR scripts -->
  <active-response>
    <disabled>no</disabled>
  </active-response>

  <!-- Log collection: what logs the agent watches -->
  <localfile>
    <log_format>syslog</log_format>
    <location>/var/log/syslog</location>
  </localfile>

  <!-- File integrity monitoring -->
  <syscheck>
    <directories>/etc,/usr/bin</directories>
  </syscheck>
</ossec_config>
```

For AR purposes, the important part is `<active-response><disabled>no</disabled>`.
This must be set to `no` (which is the default) for the agent to accept and
execute AR commands from the Manager.

### `/var/ossec/etc/client.keys`

Contains the agent's identity (ID, name, IP, and secret key). Created when the
agent registers with the Wazuh Manager. Without this file, the agent cannot
communicate with the Manager.

---

## Verifying the Setup

### 1. Check supervisord status

```bash
supervisorctl status
# Expected:
# wazuh-agent       RUNNING   pid 123, uptime 0:05:00
# capability-sync   RUNNING   pid 456, uptime 0:04:55
```

### 2. Check sidecar logs

```bash
tail -f /var/ossec/logs/capability-sync.log
# Expected:
# 2026-03-30T12:00:00Z [INFO] capability-sync: === ANCILE Capability Sync Sidecar ===
# 2026-03-30T12:00:00Z [INFO] capability-sync: Agent: api-gateway-nginx
# 2026-03-30T12:00:05Z [INFO] capability-sync: Agent Manager is reachable
# 2026-03-30T12:00:05Z [INFO] capability-sync: Running initial sync...
# 2026-03-30T12:00:05Z [INFO] capability-sync: Capabilities unchanged (hash=a1b2c3d4e5f6...)
```

### 3. Test a capability change

```bash
# From your workstation, update the agent's capabilities:
curl -X PUT http://localhost:8004/api/v1/agents/api-gateway-nginx \
  -H "X-API-Key: demo-elevated-key" \
  -H "Content-Type: application/json" \
  -d '{"capabilities": ["firewall-drop", "host-deny", "my-new-custom-ar"]}'

# Wait for the next poll interval, then check sidecar logs:
# Capabilities changed! local=a1b2c3d4... remote=f7e8d9c0...
# Downloading AR scripts...
# Installed AR script: my-new-custom-ar
# Restarting Wazuh agent...
# Wazuh agent restarted successfully
```

### 4. Verify AR scripts are installed

```bash
ls -la /var/ossec/active-response/bin/
# Should include both built-in and custom scripts
```

---

## Troubleshooting

| Symptom | Likely Cause | Fix |
|---------|-------------|-----|
| `AGENT_NAME is required` | Missing env var | Set `AGENT_NAME` in docker-compose or Dockerfile |
| `Agent Manager not reachable` | Network/DNS issue | Check container networking, ensure agent-manager is healthy |
| `Agent 'x' not found` | Agent not registered | Register the agent: `POST /api/v1/agents` |
| `No custom scripts to download` | Only built-in capabilities | This is normal -- built-ins ship with the agent package |
| AR command fails silently | Script not in `/var/ossec/active-response/bin/` | Check sidecar logs, verify script was downloaded |
| `wazuh-control not found` | Non-standard Wazuh install path | Set `WAZUH_CONTROL` env var to correct path |
| Hash keeps changing | Agent capabilities being modified externally | Check who/what is calling PUT /api/v1/agents |

---

## Security Notes

- The sidecar uses `X-API-Key` authentication. Use a dedicated read-only API key in production, not the elevated key.
- Scripts downloaded from the Agent Manager are set to `750` permissions (`root:wazuh`). Only root and the wazuh group can execute them.
- The Agent Manager should be behind a reverse proxy with TLS in production. Set `AGENT_MANAGER_URL=https://...` accordingly.
- The sidecar does **not** execute downloaded scripts -- it only places them in the AR directory. Execution is triggered by the Wazuh Manager through `wazuh-execd`.
