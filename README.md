# pg_log_parser

Find which database users and hosts are hammering the authentication layer
(PAM / Kerberos / KDC), straight from PostgreSQL connection logs — no agents, no database,
no third‑party Python packages.

`pg_conn_report.py` turns raw PostgreSQL logs into a normalized event table and then into
per‑database / per‑user connection, disconnection and **authentication‑failure** counts
bucketed over time, with a plain‑text summary, a CSV, and a self‑contained HTML dashboard.

## Requirements

- **Python 3.6+** — standard library only. Nothing to `pip install` (no pandas, no
  matplotlib; charts are hand‑drawn inline SVG). Works on locked‑down DB hosts.
- On a minimal RHEL/Rocky host with no `python3` on PATH, use the bundled interpreter:
  `/usr/libexec/platform-python pg_conn_report.py …`

## Expected log format

The parser reads the structured, multi‑line `log_line_prefix` below (one log entry spans
several physical lines, delimited by the leading `time=`). Set this on each cluster and
turn connection logging on:

```conf
log_connections = on
log_disconnections = on
logging_collector = on
log_line_prefix = 'time=%m\n    appl=%a\n    user=%u\n    db=%d\n    remote=%h\n    proc=%p\n    cmd=%i\n    session=%c\n    session_line=%l\n    session_ts=%s\n    vtrx=%v\n    trx=%x\n    sqlstate=%e msg='
```

> Note: `log_line_prefix` must be a **single line using `\n` escapes** (PostgreSQL's config
> lexer expands them to real newlines). `ALTER SYSTEM` rejects literal newlines and
> `postgresql.conf` can't span lines, so put the line above in a `postgresql.conf` include.

Attribution comes from the prefix `user=` / `db=` fields and the auth method from the
`connection authenticated: … method=X` line, so it is independent of the auth method — the
same tool works for `scram`, `md5`, `pam`, and `gssapi`/Kerberos logs.

## Directory layout

Put one folder per PostgreSQL **instance** (one postmaster = one log stream, many
databases) under a root directory, named `<server>__<cluster>` — hostname and
`cluster_name` joined by two underscores:

```
logs/
├── pghost01__main/          postgresql.log  (or postgresql-Mon.log … day-of-week files)
├── pghost01__analytics/     postgresql-*.log
└── pghost02__main/          postgresql-*.log
```

`server` = the part before the last `__`, `cluster` = the rest. All `postgresql*.log*`
files in a folder are read and merged. Use `--sep` to change the separator.

## Usage

```bash
# 1. parse: each instance's logs -> a normalized events.csv written INTO its folder
python3 pg_conn_report.py parse logs/

# parse just ONE instance (leave the already-parsed ones untouched):
python3 pg_conn_report.py parse logs/pghost01__main

# incremental: skip instances whose events.csv is already newer than their logs:
python3 pg_conn_report.py parse logs/ --skip-existing

# only parse events at/after a UTC time:
python3 pg_conn_report.py parse logs/ --begin-time "2026-01-15 00:00"

# 2. report: aggregate a chosen set of instances -> CSV + text + HTML
python3 pg_conn_report.py report logs/ --out-dir report --freq 300

# report over a specific subset of instances:
python3 pg_conn_report.py report logs/pghost01__main logs/pghost02__main --out-dir report
```

`--freq` is the time‑bucket size in seconds (default 300 = 5 minutes).

### `events.csv` (per instance, from `parse`)

```
datetime,user,db,action,result,auth_type,remote,server,cluster,instance
2026-01-15 09:20:08,app_user,orders,connected,success,pam,198.51.100.24,pghost01,main,pghost01__main
2026-01-15 09:20:08,batch_loader,orders,connected,failure,pam,203.0.113.14,pghost01,main,pghost01__main
```

Because events are stored one row per event, you can re‑`report` at any `--freq`, or slice
`events.csv` directly (`grep ',failure,'`) without re‑parsing logs.

### `report/` outputs (from `report`)

| file | contents |
|---|---|
| `report_buckets.csv` | `bucket_start,server,cluster,instance,database,user,connected_success,connected_failure,disconnected` |
| `report_sources.csv` | per (instance, database, user, source IP): connections, disconnections, auth_failures - which IP the errors come from and which database |
| `report_summary.txt` | connections by auth method (PAM vs direct), top auth‑failure users, failures by auth type, top talkers |
| `report.html` | self‑contained interactive dashboard (inline SVG + vanilla JS, no libraries): PAM-vs-direct + top-offender charts, and a connections-over-time chart with a granularity switch (1 min / 15 min / hourly / daily) and hover tooltips showing the time and counts; plus a per-source table (user, IP, database, instance) |

## Event mapping

| log line | action | result | auth_type |
|---|---|---|---|
| `connection authorized` | connected | success | session's `method=` |
| FATAL `<T> authentication failed for user` | connected | failure | `<T>` (pam / password / gssapi) |
| `disconnection:` | disconnected | success | session's `method=` |
| `connection authenticated: … method=X` | *(feeds `auth_type`, not itself a row)* | | |

Each failed login is counted once (the `FATAL` line); its `LOG pam_authenticate failed` and
`DETAIL` companions are not double‑counted.

## License

See [LICENSE](LICENSE).
