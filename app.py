"""MAB Manager - a small web GUI for FreeRADIUS MAC Authentication Bypass
on top of the standard FreeRADIUS PostgreSQL schema
(radcheck / radusergroup / radgroupreply / radpostauth / radacct).
"""
import csv
import hashlib
import hmac
import io
import logging
import os
import re
import secrets
import socket
from datetime import timedelta
from functools import wraps
from urllib.parse import urlsplit

import psycopg
from psycopg.rows import dict_row
from flask import (Flask, Response, abort, flash, g, redirect, render_template,
                   request, session, url_for)

try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))
except ImportError:
    pass

# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------
DB = dict(
    host=os.getenv("DB_HOST", "127.0.0.1"),
    port=int(os.getenv("DB_PORT", "5432")),
    user=os.getenv("DB_USER", "radius"),
    password=os.getenv("DB_PASSWORD", ""),
    dbname=os.getenv("DB_NAME", "radius"),
    connect_timeout=5,
)
ADMIN_USER = os.getenv("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
# plain   -> aabbccddeeff      (default, what Cisco MAB sends as User-Name)
# dash    -> aa-bb-cc-dd-ee-ff
# colon   -> aa:bb:cc:dd:ee:ff
# dot     -> aabb.ccdd.eeff
MAC_FORMAT = os.getenv("MAC_FORMAT", "plain").lower()
MAC_UPPER = os.getenv("MAC_UPPERCASE", "0") == "1"
# accept   -> radcheck: Auth-Type := Accept            (matches your existing rows)
# password -> radcheck: Cleartext-Password := <mac>    (for NAS that sends PAP with mac as password)
CHECK_MODE = os.getenv("MAB_CHECK_MODE", "accept").lower()
PAGE_SIZE = 50

app = Flask(__name__)
log = logging.getLogger("mab")
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

_secret = os.getenv("SECRET_KEY", "").strip()
if not _secret:
    # Stable fallback so sessions survive restarts and work across replicas; set SECRET_KEY anyway.
    _secret = hashlib.sha256(f"mab-manager|{DB['password']}|{ADMIN_PASSWORD}".encode()).hexdigest()
    log.warning("SECRET_KEY is not set - using a key derived from the passwords. Set SECRET_KEY.")
app.secret_key = _secret
# Diagnostics: which process answered, and which key it signs cookies with (a hash prefix, not the key).
INSTANCE = f"{socket.gethostname()}:{os.getpid()}"
KEY_FP = hashlib.sha256(_secret.encode()).hexdigest()[:8]
app.config.update(
    # Own cookie name: browsers share cookies between ports of one host, so the generic
    # "session" name gets overwritten by any other Flask app on the same host/IP.
    SESSION_COOKIE_NAME=os.getenv("SESSION_COOKIE_NAME", "mab_manager_session"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("COOKIE_SECURE", "0") == "1",  # set 1 only when served over HTTPS
    PERMANENT_SESSION_LIFETIME=timedelta(hours=int(os.getenv("SESSION_HOURS", "12"))),
)
if os.getenv("BEHIND_PROXY", "0") == "1":  # e.g. behind Traefik ingress on k3s
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def db():
    if "db" not in g:
        g.db = psycopg.connect(**DB, row_factory=dict_row)
    return g.db


@app.teardown_appcontext
def close_db(exc):
    conn = g.pop("db", None)
    if conn is not None:
        if exc is None:
            conn.commit()
        else:
            conn.rollback()
        conn.close()


def q(sql, params=None, one=False):
    with db().cursor() as cur:
        cur.execute(sql, params or ())
        if cur.description is None:
            return None
        return cur.fetchone() if one else cur.fetchall()


HEX12 = re.compile(r"^[0-9a-f]{12}$")


def normalize_mac(raw):
    """Accept any common MAC notation, return it in the configured format or None."""
    h = re.sub(r"[^0-9a-fA-F]", "", raw or "").lower()
    if not HEX12.match(h):
        return None
    pairs = [h[i:i + 2] for i in range(0, 12, 2)]
    if MAC_FORMAT == "dash":
        out = "-".join(pairs)
    elif MAC_FORMAT == "colon":
        out = ":".join(pairs)
    elif MAC_FORMAT == "dot":
        out = f"{h[0:4]}.{h[4:8]}.{h[8:12]}"
    else:
        out = h
    return out.upper() if MAC_UPPER else out


def pretty_mac(mac):
    h = re.sub(r"[^0-9a-fA-F]", "", mac or "").lower()
    if len(h) != 12:
        return mac
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


app.jinja_env.filters["pmac"] = pretty_mac


def has_notes_table():
    if "notes" not in g:
        g.notes = q("select to_regclass('public.mab_device_info') is not null as x", one=True)["x"]
    return g.notes


def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def check_csrf():
    if request.method != "POST":
        return None
    tok = request.form.get("_csrf", "")
    expected = session.get("_csrf", "")
    if tok and expected and hmac.compare_digest(tok, expected):
        return None
    # Explain the failure in the log so it can be diagnosed, then recover instead of a dead-end 400.
    # The scheme the *browser* used. Behind a TLS proxy the app itself only sees HTTP, so ask the
    # browser: form POSTs carry an Origin (or Referer) header with the real scheme.
    origin = request.headers.get("Origin") or request.referrer or ""
    browser_https = origin.startswith("https://") or request.is_secure
    cookie_name = app.config["SESSION_COOKIE_NAME"]
    if cookie_name not in request.cookies:
        if app.config["SESSION_COOKIE_SECURE"] and not browser_https:
            reason = "no session cookie: COOKIE_SECURE=1 but the browser is on plain HTTP"
        else:
            reason = "no session cookie (page opened before an update/restart, or cookies blocked)"
    elif not session:
        reason = (f"session cookie unreadable by instance {INSTANCE} key {KEY_FP}: it was signed with a "
                  "different SECRET_KEY (another instance behind the same name, or the key changed)")
    elif not expected:
        reason = ("session readable but has no form token: the login page was not rendered by this app "
                  "(cached by a proxy or browser?)")
    else:
        reason = "form token is from an older session"
    log.warning("CSRF check failed for %s %s from %s (origin %s) [instance %s key %s]: %s", request.method,
                request.path, request.remote_addr, origin or "-", INSTANCE, KEY_FP, reason)
    if reason.startswith("no session cookie: COOKIE_SECURE"):
        # can't use flash(): it lives in the very cookie the browser refuses on HTTP
        return redirect(url_for("login", next=request.args.get("next", "/"), hint="https"))
    else:
        flash(f"Your session expired or the page was out of date - please try again. ({reason})", "error")
    if request.path == url_for("login"):
        return redirect(url_for("login", next=request.args.get("next", "/")))
    # back to the page the form was on (path only, so this can't redirect to another site)
    back = urlsplit(request.referrer or "")
    path = back.path + (f"?{back.query}" if back.query else "")
    if path.startswith("/") and not path.startswith("//"):
        return redirect(path)
    return redirect(url_for("dashboard"))


def login_required(f):
    @wraps(f)
    def wrapper(*a, **kw):
        if not session.get("user"):
            return redirect(url_for("login", next=request.path))
        return f(*a, **kw)
    return wrapper


def all_groups():
    return q("""
        select g.groupname,
               max(case when r.attribute = 'Tunnel-Private-Group-Id' then r.value end) as vlan,
               (select count(*) from radusergroup u where u.groupname = g.groupname) as members
        from (select groupname from radgroupreply
              union select groupname from radgroupcheck
              union select groupname from radusergroup) g
        left join radgroupreply r on r.groupname = g.groupname
        group by g.groupname order by g.groupname""")


def device_exists(mac):
    return q("select 1 from radcheck where username=%s limit 1", (mac,), one=True) is not None


def write_device(mac, group, enabled=True, description=None, new=True):
    """Create or update a MAB device. Caller handles the transaction (auto-commit at request end)."""
    if new and CHECK_MODE == "password":
        q("insert into radcheck(username,attribute,op,value) values(%s,'Cleartext-Password',':=',%s)",
          (mac, mac))
    set_enabled(mac, enabled)
    q("delete from radusergroup where username=%s", (mac,))
    if group:
        q("insert into radusergroup(username,groupname,priority) values(%s,%s,1)", (mac, group))
    if has_notes_table() and description is not None:
        q("""insert into mab_device_info(username,description,updated_at) values(%s,%s,now())
             on conflict (username) do update set description=excluded.description, updated_at=now()""",
          (mac, description.strip()))


def set_enabled(mac, enabled):
    q("delete from radcheck where username=%s and attribute='Auth-Type'", (mac,))
    if enabled and CHECK_MODE == "password":
        return  # Cleartext-Password alone authenticates
    q("insert into radcheck(username,attribute,op,value) values(%s,'Auth-Type',':=',%s)",
      (mac, "Accept" if enabled else "Reject"))


# --------------------------------------------------------------------------
# Auth
# --------------------------------------------------------------------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u, p = request.form.get("username", ""), request.form.get("password", "")
        if ADMIN_PASSWORD and hmac.compare_digest(u, ADMIN_USER) and hmac.compare_digest(p, ADMIN_PASSWORD):
            session.clear()
            session.permanent = True
            session["user"] = u
            nxt = request.args.get("next", "/")
            return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else "/")
        flash("Wrong username or password." if ADMIN_PASSWORD else
              "ADMIN_PASSWORD is not set in .env - login is disabled.", "error")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


# --------------------------------------------------------------------------
# Dashboard
# --------------------------------------------------------------------------
@app.route("/")
@login_required
def dashboard():
    stats = q("""
        select
          (select count(distinct username) from radcheck) as devices,
          (select count(distinct username) from radcheck where attribute='Auth-Type' and value='Reject') as disabled,
          (select count(*) from (select groupname from radgroupreply union select groupname from radusergroup) x) as groups,
          (select count(*) from radpostauth where authdate > now() - interval '24 hours' and reply='Access-Accept') as acc24,
          (select count(*) from radpostauth where authdate > now() - interval '24 hours' and reply<>'Access-Accept') as rej24,
          (select count(*) from radacct where acctstoptime is null) as active
        """, one=True)
    unknown = q("""
        select p.username, count(*) as attempts, max(p.authdate) as last, max(p.callingstationid) as station,
               max(p.calledstationid) as called
        from radpostauth p
        where p.reply <> 'Access-Accept'
          and not exists (select 1 from radcheck c where c.username = p.username)
          and p.authdate > now() - interval '7 days'
        group by p.username order by last desc limit 10""")
    recent = q("select * from radpostauth order by authdate desc limit 15")
    return render_template("dashboard.html", stats=stats, unknown=unknown, recent=recent, groups=all_groups(),
                           known=known_set([r["username"] for r in recent]))


def known_set(names):
    if not names:
        return set()
    rows = q("select distinct username from radcheck where username = any(%s)", (list(set(names)),))
    return {r["username"] for r in rows}


# --------------------------------------------------------------------------
# Devices
# --------------------------------------------------------------------------
@app.route("/devices")
@login_required
def devices():
    search = request.args.get("q", "").strip()
    group = request.args.get("group", "")
    status = request.args.get("status", "")
    page = max(int(request.args.get("page", 1) or 1), 1)

    notes = has_notes_table()
    where, params = ["1=1"], []
    if search:
        hexpart = re.sub(r"[^0-9a-fA-F]", "", search).lower()
        cond = "d.username ilike %s"
        params.append(f"%{search}%")
        if hexpart and len(hexpart) >= 2:
            cond += " or regexp_replace(lower(d.username), '[^0-9a-f]', '', 'g') like %s"
            params.append(f"%{hexpart}%")
        if notes:
            cond += " or i.description ilike %s"
            params.append(f"%{search}%")
        where.append(f"({cond})")
    if group == "__none__":
        where.append("ug.groupname is null")
    elif group:
        where.append("ug.groupname = %s")
        params.append(group)
    if status == "enabled":
        where.append("coalesce(at.value,'Accept') <> 'Reject'")
    elif status == "disabled":
        where.append("at.value = 'Reject'")

    notes_join = "left join mab_device_info i on i.username = d.username" if notes else ""
    notes_col = "i.description" if notes else "null::text"
    base = f"""
        from (select distinct username from radcheck) d
        left join lateral (select groupname from radusergroup u where u.username=d.username
                           order by priority limit 1) ug on true
        left join lateral (select value from radcheck c where c.username=d.username
                           and c.attribute='Auth-Type' limit 1) at on true
        {notes_join}
        where {' and '.join(where)}"""
    total = q("select count(*) as n " + base, params, one=True)["n"]
    rows = q(f"""
        select d.username, ug.groupname, coalesce(at.value,'Accept') as authtype, {notes_col} as description,
               (select max(authdate) from radpostauth p where p.username=d.username
                  and p.reply='Access-Accept') as last_seen,
               (select max(nasipaddress::text) from radacct a where a.username=d.username
                  and a.acctstoptime is null) as online_nas
        {base} order by d.username limit %s offset %s""", params + [PAGE_SIZE, (page - 1) * PAGE_SIZE])
    groups = all_groups()
    vlan_of = {gr["groupname"]: gr["vlan"] for gr in groups}
    return render_template("devices.html", rows=rows, groups=groups, vlan_of=vlan_of, total=total,
                           page=page, pages=max((total + PAGE_SIZE - 1) // PAGE_SIZE, 1),
                           search=search, group=group, status=status, notes=notes)


@app.route("/devices/add", methods=["POST"])
@login_required
def device_add():
    mac = normalize_mac(request.form.get("mac"))
    if not mac:
        flash("Invalid MAC address.", "error")
        return redirect(request.referrer or url_for("devices"))
    if device_exists(mac):
        flash(f"{pretty_mac(mac)} already exists.", "error")
        return redirect(url_for("devices", q=mac))
    write_device(mac, request.form.get("group") or None,
                 enabled=request.form.get("enabled", "1") == "1",
                 description=request.form.get("description", ""), new=True)
    flash(f"Added {pretty_mac(mac)}.", "ok")
    return redirect(request.form.get("back") or url_for("devices"))


@app.route("/devices/<mac>/edit", methods=["GET", "POST"])
@login_required
def device_edit(mac):
    if not device_exists(mac):
        abort(404)
    if request.method == "POST":
        write_device(mac, request.form.get("group") or None,
                     enabled=request.form.get("enabled") == "1",
                     description=request.form.get("description", ""), new=False)
        flash(f"Saved {pretty_mac(mac)}.", "ok")
        return redirect(url_for("devices"))
    check = q("select * from radcheck where username=%s order by id", (mac,))
    reply = q("select * from radreply where username=%s order by id", (mac,))
    ug = q("select groupname from radusergroup where username=%s order by priority limit 1", (mac,), one=True)
    desc = None
    if has_notes_table():
        r = q("select description from mab_device_info where username=%s", (mac,), one=True)
        desc = r["description"] if r else ""
    enabled = not any(c["attribute"] == "Auth-Type" and c["value"] == "Reject" for c in check)
    logs = q("select * from radpostauth where username=%s order by authdate desc limit 20", (mac,))
    sessions = q("select * from radacct where username=%s order by acctstarttime desc nulls last limit 10", (mac,))
    return render_template("device_edit.html", mac=mac, check=check, reply=reply,
                           group=ug["groupname"] if ug else "", groups=all_groups(),
                           desc=desc, enabled=enabled, logs=logs, sessions=sessions,
                           notes=has_notes_table())


@app.route("/devices/<mac>/toggle", methods=["POST"])
@login_required
def device_toggle(mac):
    if not device_exists(mac):
        abort(404)
    disabled = q("select 1 from radcheck where username=%s and attribute='Auth-Type' and value='Reject'",
                 (mac,), one=True) is not None
    set_enabled(mac, disabled)
    flash(f"{pretty_mac(mac)} {'enabled' if disabled else 'disabled'}.", "ok")
    return redirect(request.referrer or url_for("devices"))


@app.route("/devices/<mac>/delete", methods=["POST"])
@login_required
def device_delete(mac):
    for t in ("radcheck", "radreply", "radusergroup"):
        q(f"delete from {t} where username=%s", (mac,))
    if has_notes_table():
        q("delete from mab_device_info where username=%s", (mac,))
    flash(f"Deleted {pretty_mac(mac)}.", "ok")
    return redirect(url_for("devices"))


@app.route("/devices/bulk", methods=["POST"])
@login_required
def device_bulk():
    macs = request.form.getlist("sel")
    action = request.form.get("action")
    if not macs:
        flash("Nothing selected.", "error")
        return redirect(request.referrer or url_for("devices"))
    for mac in macs:
        if not device_exists(mac):
            continue
        if action == "enable":
            set_enabled(mac, True)
        elif action == "disable":
            set_enabled(mac, False)
        elif action == "delete":
            for t in ("radcheck", "radreply", "radusergroup"):
                q(f"delete from {t} where username=%s", (mac,))
            if has_notes_table():
                q("delete from mab_device_info where username=%s", (mac,))
        elif action.startswith("group:"):
            q("delete from radusergroup where username=%s", (mac,))
            grp = action[6:]
            if grp:
                q("insert into radusergroup(username,groupname,priority) values(%s,%s,1)", (mac, grp))
    flash(f"Applied to {len(macs)} device(s).", "ok")
    return redirect(request.referrer or url_for("devices"))


@app.route("/devices/import", methods=["GET", "POST"])
@login_required
def device_import():
    if request.method == "POST":
        f = request.files.get("file")
        text = f.read().decode("utf-8-sig", errors="replace") if f and f.filename else request.form.get("text", "")
        default_group = request.form.get("group") or None
        update = request.form.get("update") == "1"
        added = updated = skipped = 0
        errors = []
        known_groups = {gr["groupname"] for gr in all_groups()}
        for i, row in enumerate(csv.reader(io.StringIO(text)), 1):
            if not row or not row[0].strip() or row[0].strip().lower() in ("mac", "#mac") or row[0].startswith("#"):
                continue
            mac = normalize_mac(row[0])
            if not mac:
                errors.append(f"line {i}: invalid MAC '{row[0]}'")
                continue
            grp = (row[1].strip() if len(row) > 1 and row[1].strip() else default_group)
            if grp and grp not in known_groups:
                errors.append(f"line {i}: unknown group '{grp}'")
                continue
            desc = row[2].strip() if len(row) > 2 else ""
            if device_exists(mac):
                if update:
                    write_device(mac, grp, enabled=True, description=desc or None, new=False)
                    updated += 1
                else:
                    skipped += 1
                continue
            write_device(mac, grp, description=desc, new=True)
            added += 1
        flash(f"Import: {added} added, {updated} updated, {skipped} skipped (already exist), "
              f"{len(errors)} error(s).", "ok" if not errors else "error")
        for e in errors[:20]:
            flash(e, "error")
        return redirect(url_for("devices"))
    return render_template("import.html", groups=all_groups(), notes=has_notes_table())


@app.route("/devices/export.csv")
@login_required
def device_export():
    notes = has_notes_table()
    rows = q(f"""
        select d.username,
               (select groupname from radusergroup u where u.username=d.username order by priority limit 1) as grp,
               {"(select description from mab_device_info i where i.username=d.username)" if notes else "''"} as descr,
               coalesce((select value from radcheck c where c.username=d.username and attribute='Auth-Type' limit 1),
                        'Accept') as authtype
        from (select distinct username from radcheck) d order by 1""")
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["mac", "group", "description", "status"])
    for r in rows:
        w.writerow([r["username"], r["grp"] or "", r["descr"] or "",
                    "disabled" if r["authtype"] == "Reject" else "enabled"])
    return Response(out.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=mab_devices.csv"})


@app.route("/notes/enable", methods=["POST"])
@login_required
def enable_notes():
    q("""create table if not exists mab_device_info (
            username varchar(64) primary key,
            description text not null default '',
            updated_at timestamptz not null default now())""")
    flash("Description column enabled (table mab_device_info created).", "ok")
    return redirect(url_for("devices"))


# --------------------------------------------------------------------------
# Groups / VLANs
# --------------------------------------------------------------------------
VLAN_ATTRS = ("Tunnel-Type", "Tunnel-Medium-Type", "Tunnel-Private-Group-Id")


@app.route("/groups")
@login_required
def groups():
    gl = all_groups()
    attrs = q("select * from radgroupreply order by groupname, id")
    checks = q("select * from radgroupcheck order by groupname, id")
    return render_template("groups.html", groups=gl, attrs=attrs, checks=checks)


@app.route("/groups/save", methods=["POST"])
@login_required
def group_save():
    name = request.form.get("groupname", "").strip()
    vlan = request.form.get("vlan", "").strip()
    original = request.form.get("original", "").strip()
    if not re.match(r"^[A-Za-z0-9_.\-]{1,64}$", name):
        flash("Group name may contain letters, digits, _ . - (max 64).", "error")
        return redirect(url_for("groups"))
    if vlan and not re.match(r"^[A-Za-z0-9_.\-]{1,32}$", vlan):
        flash("VLAN must be a VLAN id or VLAN name.", "error")
        return redirect(url_for("groups"))
    if original and original != name:
        if q("select 1 from (select groupname from radgroupreply union select groupname from radusergroup) x "
             "where groupname=%s", (name,), one=True):
            flash(f"Group '{name}' already exists.", "error")
            return redirect(url_for("groups"))
        for t in ("radgroupreply", "radgroupcheck", "radusergroup"):
            q(f"update {t} set groupname=%s where groupname=%s", (name, original))
    elif not original and q("select 1 from radgroupreply where groupname=%s union "
                            "select 1 from radusergroup where groupname=%s", (name, name), one=True):
        flash(f"Group '{name}' already exists.", "error")
        return redirect(url_for("groups"))
    q("delete from radgroupreply where groupname=%s and attribute = any(%s)", (name, list(VLAN_ATTRS)))
    if vlan:
        for attr, val in zip(VLAN_ATTRS, ("13", "6", vlan)):  # 13 = VLAN, 6 = IEEE-802
            q("insert into radgroupreply(groupname,attribute,op,value) values(%s,%s,'=',%s)", (name, attr, val))
    elif not q("select 1 from radgroupreply where groupname=%s", (name,), one=True):
        # keep the group visible even without a VLAN (devices get accepted on the port's default VLAN)
        q("insert into radgroupreply(groupname,attribute,op,value) values(%s,'Reply-Message','=',%s)",
          (name, f"MAB {name}"))
    flash(f"Group '{name}' saved.", "ok")
    return redirect(url_for("groups"))


@app.route("/groups/<name>/delete", methods=["POST"])
@login_required
def group_delete(name):
    n = q("select count(*) as n from radusergroup where groupname=%s", (name,), one=True)["n"]
    if n and request.form.get("force") != "1":
        flash(f"Group '{name}' still has {n} device(s). Move them first.", "error")
        return redirect(url_for("groups"))
    for t in ("radgroupreply", "radgroupcheck", "radusergroup"):
        q(f"delete from {t} where groupname=%s", (name,))
    flash(f"Group '{name}' deleted.", "ok")
    return redirect(url_for("groups"))


@app.route("/groups/attr", methods=["POST"])
@login_required
def group_attr():
    """Add or delete arbitrary reply attributes (e.g. Filter-Id, Session-Timeout)."""
    if request.form.get("delete"):
        q("delete from radgroupreply where id=%s", (int(request.form["delete"]),))
        flash("Attribute removed.", "ok")
    else:
        gname = request.form.get("groupname", "").strip()
        attr = request.form.get("attribute", "").strip()
        op = request.form.get("op", "=")
        val = request.form.get("value", "").strip()
        if not (gname and attr and val) or op not in ("=", ":=", "+="):
            flash("Group, attribute and value are required.", "error")
        else:
            q("insert into radgroupreply(groupname,attribute,op,value) values(%s,%s,%s,%s)", (gname, attr, op, val))
            flash("Attribute added.", "ok")
    return redirect(url_for("groups"))


# --------------------------------------------------------------------------
# Logs & sessions
# --------------------------------------------------------------------------
@app.route("/logs")
@login_required
def logs():
    search = request.args.get("q", "").strip()
    result = request.args.get("result", "")
    page = max(int(request.args.get("page", 1) or 1), 1)
    where, params = ["1=1"], []
    if search:
        hexpart = re.sub(r"[^0-9a-fA-F]", "", search).lower()
        cond = "(username ilike %s or callingstationid ilike %s or calledstationid ilike %s"
        params += [f"%{search}%"] * 3
        if len(hexpart) >= 2:
            cond += " or regexp_replace(lower(username), '[^0-9a-f]', '', 'g') like %s"
            params.append(f"%{hexpart}%")
        where.append(cond + ")")
    if result == "accept":
        where.append("reply = 'Access-Accept'")
    elif result == "reject":
        where.append("reply <> 'Access-Accept'")
    w = " and ".join(where)
    total = q(f"select count(*) as n from radpostauth where {w}", params, one=True)["n"]
    rows = q(f"select * from radpostauth where {w} order by authdate desc limit %s offset %s",
             params + [PAGE_SIZE, (page - 1) * PAGE_SIZE])
    return render_template("logs.html", rows=rows, total=total, page=page,
                           pages=max((total + PAGE_SIZE - 1) // PAGE_SIZE, 1), search=search, result=result,
                           known=known_set([r["username"] for r in rows]), groups=all_groups())


@app.route("/sessions")
@login_required
def sessions():
    show = request.args.get("show", "active")
    where = "acctstoptime is null" if show == "active" else "true"
    rows = q(f"select * from radacct where {where} order by acctstarttime desc nulls last limit 200")
    return render_template("sessions.html", rows=rows, show=show)


@app.route("/healthz")
def healthz():
    """Liveness: the process answers. No DB check, so a DB outage doesn't cause restart loops."""
    return {"status": "ok", "instance": INSTANCE, "key": KEY_FP}


@app.route("/readyz")
def readyz():
    """Readiness: the database is reachable."""
    try:
        q("select 1")
        return {"status": "ok"}
    except psycopg.Error as e:
        return {"status": "db unavailable", "error": str(e).splitlines()[0]}, 503


@app.errorhandler(psycopg.OperationalError)
def db_down(e):
    return render_template("error.html", msg=f"Cannot reach the database: {e}"), 503


@app.after_request
def no_cache(resp):
    if request.endpoint != "static":
        resp.headers["Cache-Control"] = "no-store"
    resp.headers["X-MAB-Instance"] = f"{INSTANCE} key={KEY_FP}"
    return resp


@app.context_processor
def inject():
    return dict(mac_format=MAC_FORMAT, check_mode=CHECK_MODE, db_host=DB["host"], db_name=DB["dbname"])


if __name__ == "__main__":
    host = os.getenv("LISTEN_HOST", "0.0.0.0")
    port = int(os.getenv("LISTEN_PORT", "8080"))
    try:
        from waitress import serve
        print(f"MAB Manager on http://{host}:{port}  instance={INSTANCE} key={KEY_FP}")
        serve(app, host=host, port=port)
    except ImportError:
        app.run(host=host, port=port)
