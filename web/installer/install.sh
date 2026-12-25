#!/bin/sh
# Armada agent installer for Linux (systemd) and macOS (launchd).
#
#   curl -fsSL https://fleet.example.com/install.sh | \
#     sudo ARMADA_SERVER_URL=https://fleet.example.com ARMADA_ENROLLMENT_TOKEN=et_... sh
#
# Downloads the newest armada-agent release for this platform from the
# server, verifies its SHA-256, installs it as a service (started at boot,
# restarted if it stops) and enrolls. For Windows, use install.ps1.
#
# This copy comes from the server, so it can only check the download against
# what the same server says. For a check that doesn't depend on the server,
# use a pinned installer from `armadactl installer`, or set:
#   ARMADA_AGENT_VERSION   install this version rather than the newest
#   ARMADA_AGENT_SHA256    the SHA-256 the download must have
#   ARMADA_RELEASE_ROOT    sha256:... from `armadactl trust init`, written to
#                          the agent's config so it trusts only that root
# Other settings:
#   ARMADA_DOWNLOAD_ONLY=FILE  download and verify, save to FILE, install nothing
#   ARMADA_ALLOW_HTTP=1        allow an http:// server URL (test networks only)
#   ARMADA_AGENT_PROFILE=hardened  Linux: run the agent in a systemd sandbox
#                          that can write only its state directory (and
#                          folders you add); package managers need "full",
#                          the default. See docs/agent.md#service-profiles.
#   ARMADA_AGENT_USER=armada-agent  Linux: run the agent as this user (created
#                          if there is none) instead of root. Its supervisor
#                          stays root and does the jobs that need it. See
#                          docs/agent.md#an-agent-that-isnt-root.
#   ARMADA_HARDWARE_KEY=1  Linux: bind the device to a key in its TPM 2.0, so
#                          that a copy of its disk can't pass for it. See
#                          docs/security.md#hardware-bound-device-keys.
set -eu

fail() { echo "armada install: $*" >&2; exit 1; }

: "${ARMADA_SERVER_URL:?set ARMADA_SERVER_URL to the Armada server URL}"
ARMADA_SERVER_URL=${ARMADA_SERVER_URL%/}
download_only=${ARMADA_DOWNLOAD_ONLY:-}
[ -n "$download_only" ] || : "${ARMADA_ENROLLMENT_TOKEN:?set ARMADA_ENROLLMENT_TOKEN to an enrollment token}"
case "$ARMADA_SERVER_URL${ARMADA_ENROLLMENT_TOKEN:-}" in
  *'"'*|*'\'*) fail "ARMADA_SERVER_URL and ARMADA_ENROLLMENT_TOKEN can't contain quotes or backslashes" ;;
esac
profile=${ARMADA_AGENT_PROFILE:-full}
case "$profile" in
  full|hardened) ;;
  *) fail "ARMADA_AGENT_PROFILE must be full or hardened, not $profile" ;;
esac
run_as=${ARMADA_AGENT_USER:-}
case "$run_as" in
  root|[!a-z_]*|*[!a-z0-9_-]*) fail "ARMADA_AGENT_USER must be an ordinary user's name (lower-case letters, digits, - and _)" ;;
esac
hardware_key=${ARMADA_HARDWARE_KEY:-}
case "$hardware_key" in
  ''|1) ;;
  *) fail "ARMADA_HARDWARE_KEY must be 1 or not set, not $hardware_key" ;;
esac
BIN=/usr/local/bin/armada-agent
CONF_DIR=/etc/armada
STATE_DIR=/var/lib/armada

# Plain HTTP would expose the enrollment token, the device key and the
# download. It's allowed only to this machine, or when asked for.
case "$ARMADA_SERVER_URL" in
  https://*) proto="--proto =https --proto-redir =https" ;;
  http://*)
    hostport=${ARMADA_SERVER_URL#http://}
    hostport=${hostport%%/*}
    case "$hostport" in
      localhost|localhost:*|127.0.0.1|127.0.0.1:*|'[::1]'|'[::1]:'*) ;;
      *) [ "${ARMADA_ALLOW_HTTP:-}" = 1 ] || fail "ARMADA_SERVER_URL must start with https:// (http would send the enrollment token and the agent unencrypted; set ARMADA_ALLOW_HTTP=1 to allow it on a test network)" ;;
    esac
    proto= ;;
  *) fail "ARMADA_SERVER_URL must start with https://" ;;
esac

version=${ARMADA_AGENT_VERSION:-}
case "$version" in
  *[!A-Za-z0-9.+~_-]*) fail "ARMADA_AGENT_VERSION has characters a version can't have" ;;
esac
root=${ARMADA_RELEASE_ROOT:-}
if [ -n "$root" ]; then
  hex=${root#sha256:}
  case "$root" in sha256:*) ;; *) fail "ARMADA_RELEASE_ROOT must look like sha256:<64 hex digits>" ;; esac
  case "$hex" in *[!0-9a-f]*) fail "ARMADA_RELEASE_ROOT must look like sha256:<64 hex digits>" ;; esac
  [ ${#hex} -eq 64 ] || fail "ARMADA_RELEASE_ROOT must look like sha256:<64 hex digits>"
fi

if [ -z "$download_only" ]; then
  [ "$(id -u)" = 0 ] || fail "must run as root"
fi
command -v curl >/dev/null || fail "curl is required"
os=$(uname -s | tr 'A-Z' 'a-z')
case "$os" in
  linux) [ -n "$download_only" ] || command -v systemctl >/dev/null || fail "systemd is required (or install the agent manually)" ;;
  darwin)
    [ "$profile" = full ] || fail "ARMADA_AGENT_PROFILE=hardened needs systemd (Linux)"
    [ -z "$run_as" ] || fail "ARMADA_AGENT_USER works on Linux only"
    [ -z "$hardware_key" ] || fail "ARMADA_HARDWARE_KEY needs a TPM, on Linux or Windows" ;;
  *) fail "unsupported system $os (install the agent manually)" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  armv6l|armv7l) arch=arm ;;
  i386|i686) arch=386 ;;
  riscv64) arch=riscv64 ;;
  *) fail "unsupported architecture $(uname -m)" ;;
esac

# A pinned SHA-256 for this platform, or for any platform.
pin=
eval "pin=\${ARMADA_AGENT_SHA256_${os}_${arch}:-}"
[ -n "$pin" ] || pin=${ARMADA_AGENT_SHA256:-}
pin=$(printf %s "$pin" | tr 'A-F' 'a-f')
if [ -z "$pin" ] && [ "${ARMADA_PINNED:-}" = 1 ]; then
  fail "this installer has no verified armada-agent for $os/$arch; make a new one with armadactl installer once that build is uploaded"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

query="os=$os&arch=$arch"
[ -z "$version" ] || query="$query&version=$(printf %s "$version" | sed 's/+/%2B/g')"
echo "Downloading armada-agent ${version:-(newest)} for $os/$arch..."
# shellcheck disable=SC2086 # $proto is a list of options
curl -fsSL $proto -D "$tmp/headers" -o "$tmp/armada-agent" \
  "$ARMADA_SERVER_URL/api/v1/agent/download?$query" \
  || fail "download failed; has an armada-agent ${version:+$version }release for $os/$arch been uploaded?"
if [ -n "$pin" ]; then
  want=$pin
  from="the pinned SHA-256"
else
  want=$(grep -i '^x-armada-sha256:' "$tmp/headers" | tr -d '\r' | awk '{print $2}')
  from="the SHA-256 the server sent"
fi
if command -v sha256sum >/dev/null; then
  got=$(sha256sum "$tmp/armada-agent" | awk '{print $1}')
elif command -v shasum >/dev/null; then
  got=$(shasum -a 256 "$tmp/armada-agent" | awk '{print $1}')
else
  got=$(openssl dgst -sha256 -r "$tmp/armada-agent" | awk '{print $1}')
fi
[ -n "$want" ] && [ "$want" = "$got" ] || fail "checksum mismatch: expected $want ($from), got $got; nothing was installed"
chmod 0755 "$tmp/armada-agent"
"$tmp/armada-agent" -version >/dev/null || fail "downloaded agent does not run on this machine"
echo "Verified armada-agent against $from ($got)"
if [ -n "$download_only" ]; then
  cp "$tmp/armada-agent" "$download_only"
  chmod 0755 "$download_only"
  echo "Saved to $download_only; nothing installed"
  exit 0
fi

mkdir -p "$(dirname "$BIN")" # not there on a new Mac
install -m 0755 "$tmp/armada-agent" "$BIN"
mkdir -p "$CONF_DIR" "$STATE_DIR"
chmod 0700 "$CONF_DIR" "$STATE_DIR"
if [ -n "$run_as" ]; then
  id "$run_as" >/dev/null 2>&1 ||
    useradd --system --user-group --no-create-home --home-dir "$STATE_DIR" --shell /usr/sbin/nologin "$run_as" ||
    fail "could not create the user $run_as"
  mkdir -p "$STATE_DIR-helper" # the supervisor's; it must exist for the hardened profile
fi

log_files=
[ "$os" = darwin ] && log_files=',
  "log_files": { "agent": "/var/log/armada-agent.log" }'
if [ ! -f "$CONF_DIR/agent.json" ]; then
  umask 077
  root_line=
  [ -z "$root" ] || root_line="
  \"release_root\": \"$root\","
  run_as_line=
  [ -z "$run_as" ] || run_as_line="
  \"run_as\": \"$run_as\","
  hardware_key_line=
  [ -z "$hardware_key" ] || hardware_key_line='
  "hardware_key": true,'
  cat > "$CONF_DIR/agent.json" <<JSON
{
  "server_url": "$ARMADA_SERVER_URL",
  "enrollment_token": "$ARMADA_ENROLLMENT_TOKEN",
  "state_dir": "$STATE_DIR",$run_as_line$hardware_key_line$root_line
  "auto_update": true,
  "allow_reboot": true,
  "allow_exec": false$log_files
}
JSON
  echo "Wrote $CONF_DIR/agent.json"
else
  echo "Keeping existing $CONF_DIR/agent.json"
  if [ -n "$root" ] && ! grep -q '"release_root"' "$CONF_DIR/agent.json"; then
    echo "armada install: warning: $CONF_DIR/agent.json doesn't pin the release root; add \"release_root\": \"$root\" to it" >&2
  fi
  if [ -n "$run_as" ] && ! grep -q '"run_as"' "$CONF_DIR/agent.json"; then
    echo "armada install: warning: the agent still runs as root; add \"run_as\": \"$run_as\" to $CONF_DIR/agent.json, then: systemctl restart armada-agent" >&2
  fi
  if [ -n "$hardware_key" ] && ! grep -q '"hardware_key"' "$CONF_DIR/agent.json"; then
    echo "armada install: warning: the device isn't bound to its TPM; add \"hardware_key\": true to $CONF_DIR/agent.json, then: systemctl restart armada-agent" >&2
  fi
fi

if [ "$os" = darwin ]; then
  # launchd keeps the agent running and starts it at boot. It logs to its
  # own file (kept under 10 MB); launchd's file only catches crashes.
  plist=/Library/LaunchDaemons/com.armada.agent.plist
  mkdir -p /Library/LaunchDaemons
  cat > "$plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.armada.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/armada-agent</string>
    <string>-config</string><string>/etc/armada/agent.json</string>
    <string>-log-file</string><string>/var/log/armada-agent.log</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardErrorPath</key><string>/var/log/armada-agent.stderr.log</string>
</dict>
</plist>
PLIST
  chown root:wheel "$plist"
  chmod 0644 "$plist"
  launchctl bootout system/com.armada.agent 2>/dev/null || true
  launchctl bootstrap system "$plist" || fail "launchctl could not start the agent"
  echo "armada-agent installed and running. Logs: /var/log/armada-agent.log"
  echo "If the device does not appear on the server, check its setup with: sudo armada-agent doctor"
  exit 0
fi

cat > /etc/systemd/system/armada-agent.service <<'UNIT'
[Unit]
Description=Armada fleet agent
Documentation=https://github.com/nasi-lemak/armada
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=/usr/local/bin/armada-agent -config /etc/armada/agent.json
Restart=always
RestartSec=10
# Root is needed to run package install hooks and reload commands. With
# run_as in the config, only the supervisor stays root.
# It runs as root, without saying User=root: with that and a system call
# filter (the hardened profile) systemd takes away CAP_SETUID, and the agent
# couldn't be started as another user (run_as). Commands still get root's HOME.
Environment=HOME=/root USER=root LOGNAME=root SHELL=/bin/sh

[Install]
WantedBy=multi-user.target
UNIT

dropin_dir=/etc/systemd/system/armada-agent.service.d
if [ "$profile" = hardened ]; then
  mkdir -p "$dropin_dir"
  cat > "$dropin_dir/hardened.conf" <<'DROPIN'
# Hardened service profile for armada-agent (docs/agent.md#service-profiles).
# Install as /etc/systemd/system/armada-agent.service.d/hardened.conf (or
# ARMADA_AGENT_PROFILE=hardened with install.sh), then systemctl daemon-reload
# and systemctl restart armada-agent.
#
# The agent keeps everything it does itself: enrollment, check-ins,
# self-updates with rollback, restarts, reboots, logs, health checks,
# network checks and BLE. It can write only to its state directory and the
# folders you add, and so can the commands it runs (package install,
# rollback and health commands, reload commands, exec actions). Package
# managers such as apt need the full profile. Run armada-agent doctor after
# changing the config: it lists folders the sandbox blocks.
#
# Add the folders of managed_config and managed_certs, and whatever your
# install commands write, in another drop-in (paths.conf):
#   [Service]
#   ReadWritePaths=/etc/kiosk /etc/mosquitto/certs
[Service]
ProtectSystem=strict
ReadWritePaths=/var/lib/armada -/var/lib/armada-helper
ProtectHome=read-only
PrivateTmp=yes
NoNewPrivileges=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
# ProtectClock closes every device file except the usual few; hardware_key
# needs the TPM.
DeviceAllow=/dev/tpmrm0 rw
ProtectHostname=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
# AF_NETLINK for network interface details; BLE goes through BlueZ over D-Bus (AF_UNIX).
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
# Reading root's files and logs, chown of certificates, ping, SMART (raw disk I/O),
# and starting the agent as another user (run_as).
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_FSETID CAP_KILL CAP_NET_RAW CAP_SYS_RAWIO CAP_SETUID CAP_SETGID
UMask=0077
DROPIN
  echo "Using the hardened service profile: the agent can write only to $STATE_DIR and folders added"
  echo "with ReadWritePaths in $dropin_dir. Check with: sudo armada-agent doctor"
else
  # Installing again with the full profile removes the hardened one.
  rm -f "$dropin_dir/hardened.conf"
fi

systemctl daemon-reload
systemctl enable armada-agent >/dev/null
systemctl restart armada-agent
echo "armada-agent installed and running. Follow logs with: journalctl -u armada-agent -f"
echo "If the device does not appear on the server, check its setup with: sudo armada-agent doctor"
