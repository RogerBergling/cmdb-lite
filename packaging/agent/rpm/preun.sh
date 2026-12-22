#!/bin/sh
set -e

if [ -d /run/systemd/system ]; then
  case "${1:-0}" in
    0)
      # Final erase, not an upgrade.
      systemctl disable --now cmdb-agent.service >/dev/null 2>&1 || true
      ;;
    *)
      # Upgrade: stop before the binary is replaced, keep the unit enabled.
      systemctl stop cmdb-agent.service >/dev/null 2>&1 || true
      ;;
  esac
fi

exit 0
