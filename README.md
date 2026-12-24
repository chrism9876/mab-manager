# MAB Manager – web GUI for FreeRADIUS MAC Authentication Bypass

A small Flask app that manages MAB devices directly in the standard FreeRADIUS
PostgreSQL schema. FreeRADIUS needs **no config change**: it already reads these tables.

| GUI | Tables used |
|---|---|
| Devices (add / edit / enable / disable / delete / bulk / CSV import + export) | `radcheck`, `radusergroup` |
| Groups / VLANs (VLAN assignment, extra reply attributes) | `radgroupreply`, `radgroupcheck` |
| Dashboard, Auth log, "Allow" button for rejected unknown MACs | `radpostauth` |
| Sessions | `radacct` |
| Optional per-device description | `mab_device_info` (only created if you click *Enable descriptions*) |

How a device is stored (matches the rows already in your DB):

```
radcheck      aabbccddeeff  Auth-Type := Accept      (Reject = disabled)
radusergroup  aabbccddeeff  home  1
radgroupreply home  Tunnel-Type = 13 / Tunnel-Medium-Type = 6 / Tunnel-Private-Group-Id = <VLAN>
```

## Run with Docker Compose

`compose.yaml` uses the Docker Hub image, and every setting is an environment variable in it.
Fill them from a `.env` file next to `compose.yaml` (the one in this folder works as is) or from your shell:

```bash
docker compose up -d          # http://<host>:8080
docker compose logs -f
docker compose pull && docker compose up -d   # upgrade
```

`DB_PASSWORD`, `ADMIN_PASSWORD` and `SECRET_KEY` are required: compose refuses to start without them.
Everything else has a default (DB host 172.16.1.18, database `radius`, user `radius`, etc.).
`PUBLISH_PORT` changes the host port (default 8080).

## Run on k3s

The image is public on Docker Hub: **`docker.io/cm98765432/mab-manager`** (tags `1.0`, `latest`).
It contains no secrets: `.env` is excluded from the image.

Files: `Dockerfile`, `k8s/mab-manager.yaml` (Namespace `mab`, Deployment, NodePort Service),
`k8s/ingress.yaml` (optional Traefik Ingress), `k8s/deploy.sh`, `k8s/build-image.ps1`.

**Deploy:** copy the project folder (with `.env`) to a k3s server node and run:

```bash
sudo bash k8s/deploy.sh                    # http://<node-ip>:30080
sudo MAB_HOST=mab.lan bash k8s/deploy.sh   # also http://mab.lan through Traefik
```

**Release a new version** (on a PC with Docker, after `docker login`):

```powershell
.\k8s\build-image.ps1 -Version 1.1
```

Then set `image: docker.io/cm98765432/mab-manager:1.1` in `k8s/mab-manager.yaml` and re-run `deploy.sh`.

What `deploy.sh` does: it turns `.env` into the Secret `mab-manager-env`, applies the manifests and
restarts the Deployment. k3s pulls the image from Docker Hub.
Re-run it after changing `.env` or building a new image.

The pod runs as non-root with a read-only filesystem. Its probes are `/healthz` (liveness) and
`/readyz` (readiness, checks the DB). Day-to-day:

```bash
kubectl -n mab get pods
kubectl -n mab logs -f deploy/mab-manager
```

**Notes**
* **Air-gapped nodes:** run `.\k8s\build-image.ps1 -SaveTar` and put `mab-manager.tar` in the
  project folder. `deploy.sh` then imports it instead of pulling (do this on every node).
* **PostgreSQL access:** the pod connects from the node's IP (k3s NATs pod traffic), so
  `pg_hba.conf` on 172.16.1.18 must allow the k3s node IPs.
* **HTTPS:** if you add TLS to the Ingress, add `COOKIE_SECURE=1` to `.env` and re-run `deploy.sh`.
* **Remove:** `kubectl delete namespace mab`. The RADIUS database is not touched.

## Install on Linux as a systemd service

Copy this folder to the server (e.g. with `scp -r mabmanager root@server:/root/`), then:

```bash
cd /root/mabmanager
sudo bash deploy/install.sh
```

The script:

* creates the system user `mabmanager`
* copies the app to `/opt/mab-manager` and builds a virtualenv there
* installs `.env` (keeps an existing `/opt/mab-manager/.env` on re-runs) with mode 640
* installs and starts `deploy/mab-manager.service` (hardened: read-only filesystem, no new privileges)

Needs `python3` and `python3-venv` (Debian/Ubuntu: `apt install python3 python3-venv`;
RHEL/Rocky: `dnf install python3`).

Day-to-day:

```bash
systemctl status mab-manager
journalctl -u mab-manager -f
sudo nano /opt/mab-manager/.env && sudo systemctl restart mab-manager
```

**Upgrade:** copy the new files over and run `sudo bash deploy/install.sh` again.
**Remove:** `sudo bash deploy/uninstall.sh` (add `--purge` to also delete `/opt/mab-manager`).
The RADIUS database is never touched by install or uninstall.

Open the port if a firewall is on: `ufw allow 8080/tcp` or
`firewall-cmd --add-port=8080/tcp --permanent && firewall-cmd --reload`.

## Run manually (Linux, for testing)

```bash
python3 -m venv venv
./venv/bin/pip install -r requirements.txt
./venv/bin/python app.py   # http://<host>:8080
```

## Run (Windows)

```powershell
python -m venv venv
.\venv\Scripts\pip install -r requirements.txt
.\venv\Scripts\python app.py
```

## Settings (.env)

* `DB_*`: PostgreSQL connection. The database name is `radius` (lower case).
* `ADMIN_USER` / `ADMIN_PASSWORD`: GUI login. `SECRET_KEY`: keeps sessions valid across restarts.
* `MAC_FORMAT`: how new MACs are written: `plain` (aabbccddeeff, Cisco MAB default), `dash`, `colon`, `dot`; `MAC_UPPERCASE=1` for upper case.
  The User-Name your switch sends must match exactly. Check the Auth log to see what it sends.
* `MAB_CHECK_MODE`: `accept` (Auth-Type := Accept) or `password` (Cleartext-Password := mac).

* `COOKIE_SECURE=1` only when the GUI is served over HTTPS. Over plain HTTP the browser then drops the
  login cookie and every form fails.
* "Session expired" messages: the container log line `CSRF check failed ... : <reason>` says why
  (`docker compose logs`, `kubectl -n mab logs deploy/mab-manager`, `journalctl -u mab-manager`).
  The session cookie is named `mab_manager_session` (override with `SESSION_COOKIE_NAME`), so other apps on
  the same host no longer clash with it.

* **"session cookie unreadable … different SECRET_KEY"**: more than one instance answers for the same
  address with different keys (two containers or pods, or an old systemd install plus a container behind the
  same proxy), or the key changed. Check with `curl -sk https://<your-host>/healthz` a few times: every answer
  must show the same `key`. Stop the extra instance, or give all of them the same `SECRET_KEY`.

## Security notes

* Put it behind HTTPS (nginx/Caddy reverse proxy) or keep it on a management VLAN only: anyone with the
  GUI login can let any MAC onto your network.
* Consider a dedicated DB user with only SELECT/INSERT/UPDATE/DELETE on the rad* tables.
* `.env` holds the DB password: `chmod 600 .env`.
