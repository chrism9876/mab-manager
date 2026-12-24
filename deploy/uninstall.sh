#!/usr/bin/env bash
# Remove the MAB Manager service. Leaves the RADIUS database untouched.
#   sudo ./deploy/uninstall.sh          # stop + remove service, keep /opt/mab-manager
#   sudo ./deploy/uninstall.sh --purge  # also delete /opt/mab-manager (incl. .env) and the service user
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run as root: sudo $0" >&2; exit 1; }

systemctl disable --now mab-manager.service 2>/dev/null || true
rm -f /etc/systemd/system/mab-manager.service
systemctl daemon-reload
echo "Service removed."

if [[ "${1:-}" == "--purge" ]]; then
  rm -rf /opt/mab-manager
  userdel mabmanager 2>/dev/null || true
  echo "Deleted /opt/mab-manager and user mabmanager."
fi
