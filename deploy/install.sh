#!/usr/bin/env bash
# Install or upgrade MAB Manager as a systemd service.
#   sudo ./deploy/install.sh
# Re-running it upgrades the code and keeps the existing /opt/mab-manager/.env.
set -euo pipefail

APP_DIR=/opt/mab-manager
APP_USER=mabmanager
UNIT=mab-manager.service
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ $EUID -ne 0 ]]; then
  echo "Run as root: sudo $0" >&2
  exit 1
fi

if ! command -v python3 >/dev/null; then
  echo "python3 not found. Install it first (Debian/Ubuntu: apt install python3 python3-venv)." >&2
  exit 1
fi
if ! python3 -c "import venv, ensurepip" 2>/dev/null; then
  echo "python3 venv module missing. Debian/Ubuntu: apt install python3-venv" >&2
  exit 1
fi

echo "==> Service user '$APP_USER'"
if ! id "$APP_USER" >/dev/null 2>&1; then
  useradd --system --home-dir "$APP_DIR" --no-create-home --shell /usr/sbin/nologin "$APP_USER"
fi

echo "==> Copying application to $APP_DIR"
mkdir -p "$APP_DIR"
cp -r "$SRC/app.py" "$SRC/requirements.txt" "$SRC/templates" "$SRC/static" "$SRC/README.md" "$APP_DIR/"
[[ -f "$SRC/.env.example" ]] && cp "$SRC/.env.example" "$APP_DIR/"

if [[ -f "$APP_DIR/.env" ]]; then
  echo "    keeping existing $APP_DIR/.env"
elif [[ -f "$SRC/.env" ]]; then
  cp "$SRC/.env" "$APP_DIR/.env"
  echo "    installed .env from $SRC"
else
  cp "$SRC/.env.example" "$APP_DIR/.env"
  echo "    !! created $APP_DIR/.env from the example - edit it before use"
fi
# strip Windows line endings in case the files were copied from a Windows PC
sed -i 's/\r$//' "$APP_DIR/.env"

echo "==> Python virtualenv"
[[ -x "$APP_DIR/venv/bin/python" ]] || python3 -m venv "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install --quiet --upgrade pip
"$APP_DIR/venv/bin/pip" install --quiet -r "$APP_DIR/requirements.txt"

echo "==> Permissions"
chown -R root:"$APP_USER" "$APP_DIR"
chmod -R u=rwX,g=rX,o= "$APP_DIR"
chmod 640 "$APP_DIR/.env"          # root can edit, service can read, nobody else

echo "==> systemd unit"
install -m 644 "$SRC/deploy/$UNIT" "/etc/systemd/system/$UNIT"
systemctl daemon-reload
systemctl enable "$UNIT" >/dev/null
systemctl restart "$UNIT"

sleep 2
if systemctl is-active --quiet "$UNIT"; then
  PORT=$(grep -E '^LISTEN_PORT=' "$APP_DIR/.env" | cut -d= -f2); PORT=${PORT:-8080}
  echo
  echo "MAB Manager is running: http://$(hostname -I 2>/dev/null | awk '{print $1}'):$PORT"
  echo "  status : systemctl status $UNIT"
  echo "  logs   : journalctl -u $UNIT -f"
  echo "  config : $APP_DIR/.env  (then: systemctl restart $UNIT)"
else
  echo "Service failed to start. Logs:" >&2
  journalctl -u "$UNIT" -n 30 --no-pager >&2
  exit 1
fi
