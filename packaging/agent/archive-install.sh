#!/bin/sh
# Install the standalone Linux cmdb-agent downloaded from a cmdb-server.
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "error: run this installer as root" >&2
  exit 1
fi

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
for file in cmdb-agent cmdb-agent.service agent.json.example; do
  if [ ! -f "$script_dir/$file" ]; then
    echo "error: missing $file next to installer" >&2
    exit 1
  fi
done

# Replacing a running executable can fail; stop the old unit first. The
# post-install block starts a configured agent again below.
if [ -d /run/systemd/system ]; then
  systemctl stop cmdb-agent.service >/dev/null 2>&1 || true
fi

install -m 0755 "$script_dir/cmdb-agent" /usr/bin/cmdb-agent
install -d -m 0755 /etc/systemd/system
install -m 0644 "$script_dir/cmdb-agent.service" \
  /etc/systemd/system/cmdb-agent.service
install -d -m 0755 /usr/share/doc/cmdb-lite-agent
install -m 0644 "$script_dir/agent.json.example" \
  /usr/share/doc/cmdb-lite-agent/agent.json.example

if ! getent group cmdb-agent >/dev/null 2>&1; then
  if command -v addgroup >/dev/null 2>&1; then
    addgroup --system cmdb-agent
  else
    groupadd --system cmdb-agent
  fi
fi
if ! getent passwd cmdb-agent >/dev/null 2>&1; then
  if command -v adduser >/dev/null 2>&1; then
    adduser --system --ingroup cmdb-agent --home /nonexistent \
      --no-create-home --disabled-login --gecos "cmdb-lite agent" \
      cmdb-agent
  else
    useradd --system --gid cmdb-agent --home-dir /nonexistent \
      --no-create-home --shell /sbin/nologin cmdb-agent
  fi
fi

install -d -o root -g cmdb-agent -m 0750 /etc/cmdb-lite-agent

if [ -d /run/systemd/system ]; then
  systemctl daemon-reload >/dev/null 2>&1 || true
  systemctl enable cmdb-agent.service >/dev/null 2>&1 || true
  if [ -f /etc/cmdb-lite-agent/agent.json ]; then
    # restart, not try-restart: the old unit was stopped above, and
    # try-restart does nothing when the unit is not already running.
    systemctl restart cmdb-agent.service >/dev/null 2>&1 || true
  fi
fi

echo "cmdb-agent installed. Run: sudo cmdb-agent enroll --server URL --token TOKEN"
