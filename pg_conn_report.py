#!/usr/bin/env python3
"""
pg_conn_report.py — analyze PostgreSQL connection logs to find WHO is bombarding the
auth (PAM/Kerberos/KDC) layer. Pure Python standard library — nothing to pip install
(important on locked-down DB servers). No pandas, no matplotlib; charts are hand-drawn
inline SVG.

Two simple stages:

  1. parse ROOT
       ROOT holds one folder per instance, named  <server>__<cluster>  (e.g.
       pghost01__main), each containing that instance's PostgreSQL log file(s).
       For every instance folder, parse the logs into a normalized event table written
       INTO that folder as events.csv, one row per event:

         datetime,user,db,action,result,auth_type,remote,server,cluster,instance

         action   = connected | disconnected
         result   = success   | failure
         auth_type= pam | scram-sha-256 | peer | password | gssapi | ... | ''

  2. report DIR [DIR ...]
       Each DIR is an instance folder (has events.csv) or a ROOT containing several.
       Aggregates the chosen set of instances into:
         report_buckets.csv   per time bucket / instance / db / user counts
         report_summary.txt    plain-text top offenders + per-user totals
         report.html           self-contained dashboard (inline SVG, no libraries)

The log format is the production multi-line structured log_line_prefix: one entry spans
several physical lines, split on the leading `time=` line; prefix fields (time=, user=,
db=, session=, remote=) are authoritative, so attribution is independent of auth method
— the same tool serves lab (scram) and production (PAM/Kerberos) logs.

Examples:
  pg_conn_report.py parse  logs/                       # parse every instance under logs/
  pg_conn_report.py parse  logs/pghost01__main         # parse just ONE instance
  pg_conn_report.py parse  logs/ --skip-existing       # only parse instances not yet done
  pg_conn_report.py parse  logs/ --begin-time "2026-01-15 00:00"   # only events at/after (UTC)
  pg_conn_report.py report logs/ --out-dir report --freq 300
  pg_conn_report.py report logs/pghost01__main logs/pghost02__main --out-dir r
"""
import argparse
import calendar
import csv
import glob
import html
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime

UNKNOWN = "[unknown]"
EVENTS = "events.csv"
DEFAULT_GLOB = "postgresql*.log*"
EVENT_COLS = ["datetime", "user", "db", "action", "result",
              "auth_type", "remote", "server", "cluster", "instance"]

RE_TS = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.\d+)?")
RE_SQLSTATE = re.compile(r"^sqlstate=(\S*)\s+msg=(.*)$", re.S)
RE_METHOD = re.compile(r"method=([A-Za-z0-9-]+)")
RE_FAILTYPE = re.compile(r"(\w+) authentication failed for user")


# --- raw log record parsing -------------------------------------------------------
def parse_ts(s):
    m = RE_TS.match(s or "")
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def iter_records(fh):
    """Yield the physical lines of each record (delimited by leading `time=` lines)."""
    block = None
    for raw in fh:
        line = raw.rstrip("\n")
        if line.startswith("time="):
            if block is not None:
                yield block
            block = [line]
        elif block is not None:
            block.append(line)
    if block is not None:
        yield block


def parse_record(block):
    rec = {"time": block[0][len("time="):].strip()}
    msg_parts, in_msg = [], False
    for ln in block[1:]:
        if in_msg:
            msg_parts.append(ln)
            continue
        s = ln.strip()
        m = RE_SQLSTATE.match(s)
        if m:
            rec["sqlstate"] = m.group(1)
            msg_parts.append(m.group(2))
            in_msg = True
        elif "=" in s:
            k, v = s.split("=", 1)
            rec[k] = v
    rec["msg"] = "\n".join(msg_parts)
    return rec


def split_instance(name, sep):
    """'<server><sep><cluster>' -> (server, cluster). Default sep is '__' (two
    underscores), which is unambiguous: hostnames use hyphens and cluster_name uses single
    underscores, so neither collides with '__'. E.g. 'db-prod-01__main' ->
    ('db-prod-01', 'main'). Splits on the last sep to tolerate an unexpected extra
    separator in the hostname."""
    if sep in name:
        server, _, cluster = name.rpartition(sep)
        return server, cluster
    return name, ""


# --- stage 1: parse logs -> events.csv --------------------------------------------
def logs_to_events(paths, server, cluster, instance, begin=None):
    """Yield normalized event dicts. Correlates session -> auth method so a successful
    connection carries the method logged on its 'connection authenticated' line.
    begin (naive UTC datetime) drops events before it, but auth-method correlation still
    runs across the boundary so a connection authenticated just before begin is attributed."""
    session_method = {}          # session id -> auth method (from 'connection authenticated')
    for path in paths:
        with open(path, "r", errors="replace") as fh:
            for block in iter_records(fh):
                rec = parse_record(block)
                msg = rec.get("msg", "")
                ts = parse_ts(rec.get("time"))
                if ts is None:
                    continue
                sess = rec.get("session", "")
                user = rec.get("user", UNKNOWN)
                db = rec.get("db", UNKNOWN)
                remote = rec.get("remote", "")
                base = dict(datetime=ts.strftime("%Y-%m-%d %H:%M:%S"), user=user, db=db,
                            remote=remote, server=server, cluster=cluster, instance=instance)

                if "connection authenticated" in msg:
                    m = RE_METHOD.search(msg)
                    if sess and m:
                        session_method[sess] = m.group(1)
                    continue                                  # not an emitted row itself

                if begin is not None and ts < begin:          # --begin-time: skip older events
                    continue

                if "connection authorized" in msg:
                    yield dict(base, action="connected", result="success",
                               auth_type=session_method.get(sess, ""))
                elif "authentication failed for user" in msg:
                    m = RE_FAILTYPE.search(msg)
                    yield dict(base, action="connected", result="failure",
                               auth_type=(m.group(1).lower() if m else "unknown"))
                elif "disconnection:" in msg:
                    yield dict(base, action="disconnected", result="success",
                               auth_type=session_method.get(sess, ""))
                    session_method.pop(sess, None)


def find_log_files(instance_dir, pattern):
    files = sorted(glob.glob(os.path.join(instance_dir, pattern)))
    return [f for f in files if os.path.isfile(f) and os.path.basename(f) != EVENTS]


def instance_dirs_under(root, pattern):
    dirs = []
    if find_log_files(root, pattern):
        dirs.append(root)
    for name in sorted(os.listdir(root)):
        d = os.path.join(root, name)
        if os.path.isdir(d) and find_log_files(d, pattern):
            dirs.append(d)
    return dirs


def events_up_to_date(instance_dir, logs):
    """True if events.csv exists and is newer than every source log (nothing to redo)."""
    out = os.path.join(instance_dir, EVENTS)
    if not os.path.isfile(out):
        return False
    return os.path.getmtime(out) >= max(os.path.getmtime(f) for f in logs)


def parse_begin(s):
    """Parse a --begin-time value (UTC): 'YYYY-MM-DD', 'YYYY-MM-DD HH:MM' or with seconds."""
    s = s.strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", s):
        s += " 00:00:00"
    elif re.match(r"^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$", s):
        s += ":00"
    dt = parse_ts(s)
    if dt is None:
        sys.exit(f"--begin-time: cannot parse '{s}' (use UTC 'YYYY-MM-DD[ HH:MM[:SS]]')")
    return dt


def cmd_parse(args):
    begin = parse_begin(args.begin_time) if args.begin_time else None
    # each ROOT can be an instance folder itself or a directory containing several;
    # multiple ROOTs let you target a specific subset. Dedup while preserving order.
    seen, dirs = set(), []
    for root in args.roots:
        for d in instance_dirs_under(root, args.glob):
            rp = os.path.realpath(d)
            if rp not in seen:
                seen.add(rp)
                dirs.append(d)
    if not dirs:
        sys.exit(f"no instance folders with logs matching '{args.glob}' under {args.roots}")

    grand = parsed = skipped = 0
    for d in dirs:
        name = os.path.basename(os.path.normpath(d))
        logs = find_log_files(d, args.glob)
        # --skip-existing is mtime-based; with --begin-time we always re-parse so the
        # time window is honored rather than trusting a possibly-stale events.csv.
        if args.skip_existing and begin is None and events_up_to_date(d, logs):
            print(f"skipped {name:28} (events.csv already up to date)")
            skipped += 1
            continue
        server, cluster = split_instance(name, args.sep)
        n = 0
        out = os.path.join(d, EVENTS)
        with open(out, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=EVENT_COLS)
            w.writeheader()
            for ev in logs_to_events(logs, server, cluster, name, begin):
                w.writerow(ev)
                n += 1
        grand += n
        parsed += 1
        print(f"parsed  {name:28} {n:>7} events -> {out}")
    print(f"done: {parsed} parsed, {skipped} skipped, {grand} events")


# --- stage 2: report --------------------------------------------------------------
def floor_bucket(ts, freq):
    epoch = int(ts.timestamp())
    return datetime.fromtimestamp(epoch - (epoch % freq))


C_OK, C_FAIL, D_OK = "connected_success", "connected_failure", "disconnected"
RCOLS = [C_OK, C_FAIL, D_OK]


def find_event_dirs(paths):
    out = []
    for p in paths:
        if os.path.isfile(os.path.join(p, EVENTS)):
            out.append(p)
        elif os.path.isdir(p):
            for name in sorted(os.listdir(p)):
                d = os.path.join(p, name)
                if os.path.isfile(os.path.join(d, EVENTS)):
                    out.append(d)
    return out


def load_events(dirs, freq):
    """Read events.csv from each dir into bucketed counts and per-user/auth totals."""
    buckets = defaultdict(lambda: dict.fromkeys(RCOLS, 0))     # (bkt,srv,clu,inst,db,user)
    user_tot = defaultdict(lambda: dict.fromkeys(RCOLS, 0))    # user
    authtype_fail = defaultdict(int)                           # auth_type -> failures
    authtype_conn = defaultdict(int)                           # auth_type -> successful conns
    # minute-resolution per instance for the interactive chart: inst -> minute_epoch(UTC)
    # -> [connections, disconnections, auth_failures]. The browser re-buckets from this.
    inst_minute = defaultdict(lambda: defaultdict(lambda: [0, 0, 0]))
    minidx = {C_OK: 0, D_OK: 1, C_FAIL: 2}
    # per source: (instance, db, user, remote_ip) -> counts. Answers "which IP, which DB".
    src_tot = defaultdict(lambda: dict.fromkeys(RCOLS, 0))
    instances = []
    for d in dirs:
        instances.append(os.path.basename(os.path.normpath(d)))
        with open(os.path.join(d, EVENTS), newline="") as fh:
            for r in csv.DictReader(fh):
                ts = parse_ts(r["datetime"])
                if ts is None:
                    continue
                col = (C_OK if (r["action"] == "connected" and r["result"] == "success")
                       else C_FAIL if r["action"] == "connected"
                       else D_OK if r["action"] == "disconnected" else None)
                if col is None:
                    continue
                b = floor_bucket(ts, freq)
                key = (b, r["server"], r["cluster"], r["instance"], r["db"], r["user"])
                buckets[key][col] += 1
                user_tot[r["user"]][col] += 1
                src_tot[(r["instance"], r["db"], r["user"], r["remote"] or "")][col] += 1
                me = calendar.timegm(ts.timetuple())           # naive-UTC -> epoch
                inst_minute[r["instance"]][me - me % 60][minidx[col]] += 1
                if col == C_FAIL:
                    authtype_fail[r["auth_type"] or "unknown"] += 1
                elif col == C_OK:
                    # blank method = no 'connection authenticated' line = trust/no-auth
                    authtype_conn[r["auth_type"] or "(none/trust)"] += 1
    return (buckets, user_tot, authtype_fail, authtype_conn,
            inst_minute, src_tot, instances)


def pam_vs_direct(authtype_conn):
    """(pam_count, direct_count): direct = every non-PAM method (scram/md5/peer/cert/trust…).
    PAM is what delegates to the OS PAM stack, i.e. what reaches the Kerberos/KDC."""
    pam = authtype_conn.get("pam", 0)
    direct = sum(n for a, n in authtype_conn.items() if a != "pam")
    return pam, direct


def write_buckets_csv(buckets, path):
    rows = sorted(buckets.items(), key=lambda kv: (kv[0][3], kv[0][0], kv[0][4], kv[0][5]))
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["bucket_start", "server", "cluster", "instance", "database", "user"] + RCOLS)
        for (b, srv, clu, inst, db, user), c in rows:
            w.writerow([b.strftime("%Y-%m-%d %H:%M:%S"), srv, clu, inst, db, user,
                        c[C_OK], c[C_FAIL], c[D_OK]])
    return len(rows)


def sources_sorted(src_tot):
    """(instance, db, user, ip, counts) rows, worst auth failures (then connections) first."""
    return sorted(
        ((inst, db, user, ip, c) for (inst, db, user, ip), c in src_tot.items()),
        key=lambda r: (r[4][C_FAIL], r[4][C_OK]), reverse=True)


def write_sources_csv(src_tot, path):
    with open(path, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["instance", "database", "user", "remote_ip",
                    "connections", "disconnections", "auth_failures"])
        for inst, db, user, ip, c in sources_sorted(src_tot):
            w.writerow([inst, db, user, ip, c[C_OK], c[D_OK], c[C_FAIL]])
    return len(src_tot)


def write_summary_txt(user_tot, authtype_fail, authtype_conn, src_tot, instances, freq, path):
    lines = []
    lines.append("PostgreSQL connection / auth report")
    lines.append("=" * 60)
    lines.append(f"instances : {', '.join(sorted(instances))}")
    lines.append(f"bucket    : {freq}s")
    tot_ok = sum(c[C_OK] for c in user_tot.values())
    tot_f = sum(c[C_FAIL] for c in user_tot.values())
    tot_d = sum(c[D_OK] for c in user_tot.values())
    lines.append(f"totals    : {tot_ok} connections, {tot_d} disconnections, {tot_f} auth failures")
    lines.append("")
    pam, direct = pam_vs_direct(authtype_conn)
    lines.append(f"Connections by authentication method  (PAM {pam} | direct/non-PAM {direct}):")
    for a, n in sorted(authtype_conn.items(), key=lambda x: -x[1]):
        tag = "   <- PAM (delegates to Kerberos/KDC)" if a == "pam" else ""
        lines.append(f"  {n:>8}  {a}{tag}")
    lines.append("")
    lines.append("Top auth-failure users (bombing the KDC/PAM):")
    fails = sorted(((u, c[C_FAIL]) for u, c in user_tot.items() if c[C_FAIL]),
                   key=lambda x: -x[1])
    if fails:
        for u, n in fails[:15]:
            lines.append(f"  {n:>8}  {u}")
    else:
        lines.append("  (none)")
    lines.append("")
    lines.append("Failures by auth_type:")
    for a, n in sorted(authtype_fail.items(), key=lambda x: -x[1]):
        lines.append(f"  {n:>8}  {a}")
    lines.append("")
    lines.append("Top sources by auth failures  (user @ IP -> db on instance):")
    src = sources_sorted(src_tot)
    shown = [r for r in src if r[4][C_FAIL]][:20] or src[:20]
    lines.append(f"  {'conns':>8} {'disc':>8} {'fail':>6}  user @ ip -> db [instance]")
    for inst, db, user, ip, c in shown:
        lines.append(f"  {c[C_OK]:>8} {c[D_OK]:>8} {c[C_FAIL]:>6}  "
                     f"{user} @ {ip or '(local)'} -> {db} [{inst}]")
    lines.append("  (full detail in report_sources.csv)")
    lines.append("")
    lines.append("Top users by connections:")
    for u, c in sorted(user_tot.items(), key=lambda x: -x[1][C_OK])[:15]:
        lines.append(f"  conns={c[C_OK]:>8}  disc={c[D_OK]:>8}  fail={c[C_FAIL]:>6}  {u}")
    text = "\n".join(lines) + "\n"
    with open(path, "w") as fh:
        fh.write(text)
    return text


# --- inline SVG (no external libraries, no JS; colors are CSS vars) ---------------
def svg_hbars(items, var, empty="(none)"):
    """items = [(label, value), ...] sorted desc. Horizontal bars; color = CSS var()."""
    if not items:
        return f'<p class="muted">{empty}</p>'
    W, LW, RH, PAD = 700, 225, 26, 6
    hmax = max(v for _, v in items) or 1
    BA = W - LW - 60
    H = PAD * 2 + RH * len(items)
    out = [f'<svg viewBox="0 0 {W} {H}" role="img">']
    y = PAD
    for label, v in items:
        bw = max(2, round(BA * v / hmax))
        lab = html.escape(str(label))
        out.append(f'<g><title>{lab}: {v}</title>'
                   f'<text class="lbl" x="4" y="{y+RH/2+4:.0f}">{lab}</text>'
                   f'<rect x="{LW}" y="{y+4}" width="{bw}" height="{RH-8}" rx="4" '
                   f'fill="var({var})"/>'
                   f'<text class="val" x="{LW+bw+6}" y="{y+RH/2+4:.0f}">{v}</text></g>')
        y += RH
    out.append("</svg>")
    return "".join(out)


# NOTE: the per-instance time-series charts are rendered in the browser (see TS_JS) so the
# viewer can switch granularity (1 min / 15 min / hourly / daily) and hover for exact
# values — the connection counts are embedded at minute resolution and re-bucketed live.

_LIGHT_TOKENS = (
 "--surface:#fcfcfb;--page:#f9f9f7;--text-primary:#0b0b0b;--text-secondary:#52514e;"
 "--muted:#898781;--grid:#e1e0d9;--axis:#c3c2b7;--border:rgba(11,11,11,.10);"
 "--s-conn:#2a78d6;--s-disc:#1baf7a;--s-fail:#e34948;--crit:#d03b3b;--fail-wash:#fdecea;")
_DARK_TOKENS = (
 "--surface:#1a1a19;--page:#0d0d0d;--text-primary:#fff;--text-secondary:#c3c2b7;"
 "--muted:#898781;--grid:#2c2c2a;--axis:#383835;--border:rgba(255,255,255,.10);"
 "--s-conn:#3987e5;--s-disc:#199e70;--s-fail:#e66767;--crit:#e66767;--fail-wash:#2b1a1a;")

# Theme tokens: OS preference via prefers-color-scheme, plus data-theme overrides so an
# explicit viewer toggle wins in both directions.
DASH_CSS = (
 f":root{{{_LIGHT_TOKENS}}}"
 f"@media (prefers-color-scheme:dark){{:root{{{_DARK_TOKENS}}}}}"
 f':root[data-theme="dark"]{{{_DARK_TOKENS}}}'
 f':root[data-theme="light"]{{{_LIGHT_TOKENS}}}'
) + """
*{box-sizing:border-box}
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;
 background:var(--page);color:var(--text-primary)}
.wrap{max-width:900px;margin:0 auto;padding:24px 20px 60px}
h1{font-size:20px;margin:0 0 2px} .sub{color:var(--text-secondary);margin:0 0 18px;font-size:14px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:8px}
.kpi{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px 16px}
.kpi .num{font-size:1.9rem;font-weight:650;font-variant-numeric:tabular-nums;line-height:1.1}
.kpi .lbl{color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.05em;margin-top:4px}
.kpi.bad .num{color:var(--crit)}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;
 padding:14px 16px;margin-top:16px}
.card h2{font-size:15px;margin:0 0 8px}
.card .cap{color:var(--text-secondary);font-size:13px;margin:-4px 0 10px}
svg{width:100%;height:auto;display:block}
svg .lbl{fill:var(--text-primary);font-size:12px}
svg .val{fill:var(--text-secondary);font-size:12px;font-variant-numeric:tabular-nums}
svg .tick{fill:var(--muted);font-size:10px;font-variant-numeric:tabular-nums}
svg .lgd{fill:var(--text-secondary);font-size:11px}
svg .grid{stroke:var(--grid);stroke-width:1}
svg .axis{stroke:var(--axis);stroke-width:1}
table{border-collapse:collapse;width:100%;font-size:14px;margin-top:4px}
th,td{border-bottom:1px solid var(--border);padding:6px 10px;text-align:right}
th:first-child,td:first-child{text-align:left}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.04em}
td{font-variant-numeric:tabular-nums}
tr.bad td{background:var(--fail-wash)}
.chart-head{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
.gran{display:inline-flex;border:1px solid var(--border);border-radius:8px;overflow:hidden}
.gran button{background:var(--surface);color:var(--text-secondary);border:0;
 padding:5px 11px;font:inherit;font-size:12px;cursor:pointer}
.gran button+button{border-left:1px solid var(--border)}
.gran button.on{background:var(--s-conn);color:#fff}
.gran button:focus-visible{outline:2px solid var(--s-conn);outline-offset:-2px}
.ts h3{font-size:13px;margin:0 0 4px;color:var(--text-secondary)}
svg .xhair{stroke:var(--muted);stroke-dasharray:3 3;stroke-width:1}
.tip{position:fixed;z-index:20;pointer-events:none;display:none;font-size:12px;
 background:var(--surface);border:1px solid var(--border);border-radius:8px;
 padding:8px 10px;box-shadow:0 6px 20px rgba(0,0,0,.18)}
.tip .tt-t{color:var(--muted);margin-bottom:5px;font-variant-numeric:tabular-nums}
.tip .tt-r{display:flex;align-items:center;gap:6px;font-variant-numeric:tabular-nums;line-height:1.5}
.tip .sw{width:9px;height:9px;border-radius:2px;display:inline-block;flex:none}
"""

# Client-side time-series: re-buckets the minute-resolution data (TSDATA) to the selected
# granularity, redraws each instance's SVG line chart, and shows a crosshair tooltip with
# the time and per-series counts on hover. Vanilla JS, no libraries. TSDATA/TSG injected.
TS_JS = r"""
(function(){
 var W=700,H=230,ML=48,MR=16,MT=30,MB=46,PW=W-ML-MR,PH=H-MT-MB;
 var SERIES=[["connections","--s-conn"],["disconnections","--s-disc"],["auth failures","--s-fail"]];
 var g=TSG, tip=document.getElementById('tip');
 function X(i,n){return ML+(n>1?PW*i/(n-1):PW/2);}
 function Y(v,ym){return MT+PH-PH*v/(ym||1);}
 function p2(n){return (n<10?'0':'')+n;}
 function fmt(t){var d=new Date(t*1000);
  var s=d.getUTCFullYear()+'-'+p2(d.getUTCMonth()+1)+'-'+p2(d.getUTCDate());
  if(g>=86400)return s;
  if(g>=3600)return s+' '+p2(d.getUTCHours())+':00';
  return s+' '+p2(d.getUTCHours())+':'+p2(d.getUTCMinutes());}
 function agg(pts){var m={},o=[];
  for(var i=0;i<pts.length;i++){var t=pts[i][0]-(pts[i][0]%g);
   if(!m[t]){m[t]=[t,0,0,0];o.push(t);}
   m[t][1]+=pts[i][1];m[t][2]+=pts[i][2];m[t][3]+=pts[i][3];}
  o.sort(function(a,b){return a-b;});return o.map(function(t){return m[t];});}
 function draw(inst,host){
  var rows=agg(inst.m),n=rows.length,ym=1;
  rows.forEach(function(r){ym=Math.max(ym,r[1],r[2],r[3]);});
  var s='<svg viewBox="0 0 '+W+' '+H+'" role="img">';
  [0,0.5,1].forEach(function(fr){var yy=MT+PH-PH*fr;
   s+='<line class="grid" x1="'+ML+'" y1="'+yy+'" x2="'+(ML+PW)+'" y2="'+yy+'"/>';
   s+='<text class="tick" x="'+(ML-6)+'" y="'+(yy+3)+'" text-anchor="end">'+Math.round(ym*fr)+'</text>';});
  s+='<line class="axis" x1="'+ML+'" y1="'+(MT+PH)+'" x2="'+(ML+PW)+'" y2="'+(MT+PH)+'"/>';
  [0,n>>1,n-1].forEach(function(i){if(i>=0&&i<n)
   s+='<text class="tick" x="'+X(i,n).toFixed(0)+'" y="'+(MT+PH+14)+'" text-anchor="middle">'+fmt(rows[i][0])+'</text>';});
  SERIES.forEach(function(se,si){
   var pts=rows.map(function(r,i){return X(i,n).toFixed(1)+','+Y(r[si+1],ym).toFixed(1);}).join(' ');
   s+='<polyline fill="none" stroke="var('+se[1]+')" stroke-width="2" stroke-linejoin="round" points="'+pts+'"/>';
   if(n<=60)rows.forEach(function(r,i){s+='<circle cx="'+X(i,n).toFixed(1)+'" cy="'+Y(r[si+1],ym).toFixed(1)+'" r="2.4" fill="var('+se[1]+')"/>';});});
  s+='<line class="xhair" x1="0" y1="'+MT+'" x2="0" y2="'+(MT+PH)+'" style="display:none"/>';
  SERIES.forEach(function(se){s+='<circle class="hd" r="3.5" fill="var('+se[1]+')" style="display:none"/>';});
  var lx=ML;SERIES.forEach(function(se){
   s+='<rect x="'+lx+'" y="'+(MT-14)+'" width="10" height="10" rx="2" fill="var('+se[1]+')"/>';
   s+='<text class="lgd" x="'+(lx+14)+'" y="'+(MT-5)+'">'+se[0]+'</text>';lx+=30+se[0].length*6.4;});
  s+='</svg>';
  host.innerHTML='<h3>'+inst.name+'</h3>'+s;
  hover(host.querySelector('svg'),rows,ym,n);}
 function hover(svg,rows,ym,n){
  var xh=svg.querySelector('.xhair'),dots=svg.querySelectorAll('.hd');
  svg.addEventListener('mousemove',function(ev){
   var rc=svg.getBoundingClientRect(),vx=(ev.clientX-rc.left)/rc.width*W;
   var i=n>1?Math.round((vx-ML)/(PW/(n-1))):0;i=Math.max(0,Math.min(n-1,i));
   var rx=X(i,n);xh.setAttribute('x1',rx);xh.setAttribute('x2',rx);xh.style.display='';
   dots.forEach(function(d,si){d.setAttribute('cx',rx);d.setAttribute('cy',Y(rows[i][si+1],ym));d.style.display='';});
   var h='<div class="tt-t">'+fmt(rows[i][0])+'</div>';
   SERIES.forEach(function(se,si){h+='<div class="tt-r"><span class="sw" style="background:var('+se[1]+')"></span>'+se[0]+': <b>'+rows[i][si+1]+'</b></div>';});
   tip.innerHTML=h;tip.style.display='block';
   var tw=tip.offsetWidth,x=ev.clientX+14,y=ev.clientY+14;
   if(x+tw>window.innerWidth)x=ev.clientX-tw-14;
   tip.style.left=x+'px';tip.style.top=y+'px';});
  svg.addEventListener('mouseleave',function(){xh.style.display='none';dots.forEach(function(d){d.style.display='none';});tip.style.display='none';});}
 function renderAll(){var root=document.getElementById('ts-charts');root.innerHTML='';
  TSDATA.forEach(function(inst){var c=document.createElement('div');c.className='card ts';root.appendChild(c);draw(inst,c);});}
 var btns=document.querySelectorAll('.gran button');
 btns.forEach(function(b){b.addEventListener('click',function(){
  g=+b.getAttribute('data-g');btns.forEach(function(x){x.classList.toggle('on',x===b);});renderAll();});});
 renderAll();
})();
"""


def choose_default_gran(inst_minute):
    """Pick a sensible starting granularity (seconds) from the data's time span."""
    mins = [m for inst in inst_minute.values() for m in inst]
    if not mins:
        return 3600
    span = max(mins) - min(mins)
    if span <= 2 * 3600:
        return 60          # <=2h -> per minute
    if span <= 24 * 3600:
        return 900         # <=1d -> 15 min
    if span <= 14 * 86400:
        return 3600        # <=2w -> hourly
    return 86400           # else -> daily


def build_html(buckets, user_tot, authtype_fail, authtype_conn,
               inst_minute, src_tot, instances, freq, path):
    tot_conn = sum(c[C_OK] for c in user_tot.values())
    tot_disc = sum(c[D_OK] for c in user_tot.values())
    tot_fail = sum(c[C_FAIL] for c in user_tot.values())
    pam, direct = pam_vs_direct(authtype_conn)

    fail_items = sorted(((u, c[C_FAIL]) for u, c in user_tot.items() if c[C_FAIL]),
                        key=lambda x: -x[1])[:15]
    conn_items = sorted(((u, c[C_OK]) for u, c in user_tot.items() if c[C_OK]),
                        key=lambda x: -x[1])[:15]
    method_items = sorted(authtype_conn.items(), key=lambda x: -x[1])

    p = []
    p.append('<div class="wrap">')
    p.append("<h1>PostgreSQL connection &amp; auth report</h1>")
    p.append(f'<p class="sub">Instances: {html.escape(", ".join(sorted(instances)))} '
             f'&middot; bucket {freq}s</p>')
    # KPI cards — PAM vs direct are first-class so the KDC-relevant volume reads at a glance
    p.append('<div class="kpis">')
    for num, lbl, bad in [(tot_conn, "connections", False),
                          (pam, "PAM (→ Kerberos)", False),
                          (direct, "direct (non-PAM)", False),
                          (tot_disc, "disconnections", False),
                          (tot_fail, "auth failures", True), (len(instances), "instances", False)]:
        cls = " bad" if (bad and num) else ""
        p.append(f'<div class="kpi{cls}"><div class="num">{num:,}</div>'
                 f'<div class="lbl">{lbl}</div></div>')
    p.append("</div>")

    p.append('<div class="card"><h2>Top auth-failure users</h2>'
             '<div class="cap">who is bombing the KDC / PAM with bad credentials or '
             'failed authentication</div>'
             + svg_hbars(fail_items, "--s-fail", "no auth failures in this selection")
             + "</div>")
    p.append('<div class="card"><h2>Connections by authentication method</h2>'
             f'<div class="cap">PAM {pam:,} (delegates to Kerberos/KDC) &middot; '
             f'direct / non-PAM {direct:,}</div>'
             + svg_hbars(method_items, "--s-conn", "no successful connections")
             + "</div>")
    p.append('<div class="card"><h2>Top talkers by connections</h2>'
             + svg_hbars(conn_items, "--s-conn") + "</div>")

    # per-instance time series — interactive (granularity switch + hover), rendered in JS
    default_g = choose_default_gran(inst_minute)
    grans = [(60, "1 min"), (900, "15 min"), (3600, "hourly"), (86400, "daily")]
    btns = "".join(
        f'<button data-g="{sec}"{" class=on" if sec == default_g else ""}>{lbl}</button>'
        for sec, lbl in grans)
    p.append('<div class="card"><div class="chart-head">'
             '<h2>Connections over time</h2>'
             f'<div class="gran" role="group" aria-label="granularity">{btns}</div>'
             '</div><div id="ts-charts"></div></div>')

    # per-user table
    p.append('<div class="card"><h2>Per-user totals</h2>'
             '<div class="cap">sorted by auth failures, then connections</div>')
    p.append("<table><tr><th>user</th><th>connections</th><th>disconnections</th>"
             "<th>auth failures</th></tr>")
    for u, c in sorted(user_tot.items(), key=lambda x: (-x[1][C_FAIL], -x[1][C_OK])):
        cls = ' class="bad"' if c[C_FAIL] else ""
        p.append(f"<tr{cls}><td>{html.escape(u)}</td><td>{c[C_OK]:,}</td>"
                 f"<td>{c[D_OK]:,}</td><td>{c[C_FAIL]:,}</td></tr>")
    p.append("</table></div>")

    # by source: which user, from which IP, into which database and instance
    p.append('<div class="card"><h2>Connections by source (user + IP + database)</h2>'
             '<div class="cap">which IP the errors come from, and which database / '
             'instance &middot; sorted by auth failures, then connections '
             '&middot; full detail in report_sources.csv</div>')
    p.append("<div style='overflow-x:auto'><table><tr><th>instance</th><th>database</th>"
             "<th>user</th><th>IP</th><th>connections</th><th>disconnections</th>"
             "<th>auth failures</th></tr>")
    src = sources_sorted(src_tot)
    for inst, db, user, ip, c in src[:60]:
        cls = ' class="bad"' if c[C_FAIL] else ""
        p.append(f"<tr{cls}><td>{html.escape(inst)}</td><td>{html.escape(db)}</td>"
                 f"<td>{html.escape(user)}</td><td>{html.escape(ip or '(local)')}</td>"
                 f"<td>{c[C_OK]:,}</td><td>{c[D_OK]:,}</td><td>{c[C_FAIL]:,}</td></tr>")
    p.append("</table></div>")
    if len(src) > 60:
        p.append(f'<div class="cap">showing top 60 of {len(src):,} sources '
                 f'(see report_sources.csv for all)</div>')
    p.append("</div>")

    p.append("</div>")                        # .wrap
    p.append('<div id="tip" class="tip"></div>')

    # minute-resolution series for the browser: [{name, m:[[epoch,conn,disc,fail], …]}, …]
    tsdata = []
    for inst in sorted(inst_minute):
        pts = [[t, v[0], v[1], v[2]] for t, v in sorted(inst_minute[inst].items())]
        tsdata.append({"name": inst, "m": pts})
    script = ("<script>var TSDATA=" + json.dumps(tsdata, separators=(",", ":"))
              + ";var TSG=" + str(default_g) + ";" + TS_JS + "</script>")

    doc = ('<!doctype html><html lang="en"><head><meta charset="utf-8">'
           '<meta name="viewport" content="width=device-width, initial-scale=1">'
           "<title>PG connection report</title><style>" + DASH_CSS + "</style></head><body>"
           + "".join(p) + script + "</body></html>")
    with open(path, "w") as fh:
        fh.write(doc)


def cmd_report(args):
    dirs = find_event_dirs(args.dirs)
    if not dirs:
        sys.exit(f"no instance folders with {EVENTS} found (run `parse` first)")
    (buckets, user_tot, authtype_fail, authtype_conn,
     inst_minute, src_tot, instances) = load_events(dirs, args.freq)
    os.makedirs(args.out_dir, exist_ok=True)

    bpath = os.path.join(args.out_dir, "report_buckets.csv")
    nrows = write_buckets_csv(buckets, bpath)
    srcpath = os.path.join(args.out_dir, "report_sources.csv")
    nsrc = write_sources_csv(src_tot, srcpath)
    spath = os.path.join(args.out_dir, "report_summary.txt")
    text = write_summary_txt(user_tot, authtype_fail, authtype_conn, src_tot,
                             instances, args.freq, spath)

    print(text)
    print(f"Wrote {bpath} ({nrows} rows)")
    print(f"Wrote {srcpath} ({nsrc} sources)")
    print(f"Wrote {spath}")
    if not args.no_html:
        hpath = os.path.join(args.out_dir, "report.html")
        build_html(buckets, user_tot, authtype_fail, authtype_conn,
                   inst_minute, src_tot, instances, args.freq, hpath)
        print(f"Wrote {hpath}")


# --- CLI --------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    # NOTE: add_subparsers(required=True) is Python 3.7+; RHEL/Rocky 8 ships 3.6, so we
    # leave it optional here and enforce it manually below (keeps the tool 3.6-compatible).
    sub = ap.add_subparsers(dest="cmd")

    p = sub.add_parser("parse", help="logs -> normalized events.csv per instance folder")
    p.add_argument("roots", nargs="+",
                   help="one or more instance folders (<server>__<cluster>) or roots "
                        "containing them; pass a single folder to parse just that instance")
    p.add_argument("--skip-existing", action="store_true",
                   help="skip an instance whose events.csv is newer than all its logs "
                        "(incremental: don't re-parse instances already done)")
    p.add_argument("--begin-time", metavar="UTC",
                   help="only parse events at/after this UTC time "
                        "('YYYY-MM-DD', 'YYYY-MM-DD HH:MM', or with seconds)")
    p.add_argument("--sep", default="__", help="server/cluster separator in folder names (default '__')")
    p.add_argument("--glob", default=DEFAULT_GLOB, help=f"log filename glob (default '{DEFAULT_GLOB}')")
    p.set_defaults(func=cmd_parse)

    r = sub.add_parser("report", help="events.csv from a set of instances -> report")
    r.add_argument("dirs", nargs="+", help="instance folders (with events.csv) or roots")
    r.add_argument("--out-dir", default="report", help="output directory (default 'report')")
    r.add_argument("--freq", type=int, default=300, help="bucket size in seconds (default 300)")
    r.add_argument("--no-html", action="store_true", help="write only CSV + text")
    r.set_defaults(func=cmd_report)

    args = ap.parse_args(argv)
    if not getattr(args, "func", None):        # no subcommand given
        ap.print_help(sys.stderr)
        sys.exit(2)
    args.func(args)


if __name__ == "__main__":
    main()
