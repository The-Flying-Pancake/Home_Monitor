# Testing

Home Monitor comes with its own tests: unit and API tests in Python, and browser checks that drive the web page in
headless Edge or Chrome. Everything runs on your own computer against a throwaway database, so you can run them
freely while you work on a change.

## Running the tests

```
py -3 tests/run_parallel.py          # everything: unit and browser tests in shards side by side
py -3 -m unittest tests.test_lan     # one test file, while you work on what it covers
HM_ONLY=t_users,t_shell py -3 tests/browser_checks.py   # some browser checks (login always runs first)
py -3 tests/run_all.py               # unit and API tests in one process
py -3 tests/run_all.py --browser     # the same, plus the browser checks
```

- **While you work**, run only the tests for the files you changed (the table below says which). Run everything
  once when you are done.
- **Shards:** `run_parallel.py` splits the tests into shards that run side by side, each with its own database, key
  and port. `run_all.py --shard N/M` and `browser_checks.py --shard N/M` run one shard on its own.
- **Results** are written to `tests/results/` (unit and browser results, plus each shard's log in `tests/results/logs/`).
- **Leaks:** add `-W error::ResourceWarning` to treat a file or database connection left open as a failure.
- **SSH checks:** set `HM_TEST_SSH_HOST=<address>` to include the SSH host key and run checks. They use a dummy
  login on purpose, so the host you point them at logs one failed login per run.

The tests never touch a real `monitor.db`, the real vault key or a monitor running on port 8080.

## What the tests cover

| Area | Tests |
| :--- | :--- |
| Encryption at rest and secrets: never in the database file, the API, logs or the audit log | `test_vault.py` |
| HTTP security, input validation, listening on the LAN | `test_api.py`, `test_lan.py` |
| SNMP, SNMPv3 and reading each kind of device | `test_protocol.py`, `test_profiles.py`, `test_custom_oids.py` |
| Storage, problems and alert rules | `test_storage.py`, `test_alerts.py` |
| Logins, two-factor codes, users, roles and device access | `test_auth.py`, `test_totp.py`, `test_users.py`, `test_scope_writes.py` |
| SSH, workflows and Fix SNMP | `test_ssh.py`, `test_workflows.py`, `test_snmpfix.py` |
| The network map and the Diagram | `test_topology.py`, `test_diagram.py` |
| Notifications, Telegram and message templates | `test_notify.py`, `test_telebot.py`, `test_tpl.py` |
| Reports and PDFs | `test_reports.py`, `test_pdfdoc.py` |
| The installer, backups, restore and updates | `test_deploy.py`, `test_update.py`, `test_backups_audit.py`, `test_compat.py` |
| Setup, the inventory, Proxmox, UniFi and Pi-hole | `test_setup.py`, `test_proxmox.py`, `test_alerts.py`, `test_devices_extra.py` |
| Escaping of everything shown in the page | `test_web_static.py` |
| The web page itself: every page, dialogs, the map, themes and phone layout | `browser_checks.py` |
| Demo mode | `test_demo.py` |

Not covered by the automated tests: the installer on a real Proxmox host, Telegram against the real service (it is
mocked) and Fix SNMP or workflows against a real host (SSH is mocked; try those by hand on a test machine first).

## What to run after a change

| Files changed | Run |
| :--- | :--- |
| `vault.py`, secret handling in `database.py` or `server.py` | `test_vault.py` |
| `poller.py`, `profiles/*.json` | `test_protocol.py`, `test_storage.py` |
| `server.py` routes, validation, scheduler | `test_api.py`, `test_storage.py`, then the browser checks |
| `auth.py` | `test_auth.py`, then the browser checks (login runs first) |
| `topology.py`, `web/map.js` | `test_topology.py`, browser "Map" |
| `diagram.py`, `web/diagram.js` | `test_diagram.py`, browser `t_diagram` |
| `workflows.py`, `ssh_runner.py`, `snmpfix.py` | `test_workflows.py`, `test_ssh.py`, `test_snmpfix.py` |
| `notify.py` | `test_notify.py` |
| `reports.py`, `pdfdoc.py` | `test_reports.py`, `test_pdfdoc.py`, browser "Reports" |
| `deploy/*` | `py -3 deploy/build.py` (it checks every script with `bash -n`), `test_deploy.py` |
| `web/*` | the browser checks, plus `test_api.py` and `test_web_static.py` |

## Demo mode

Demo mode runs the app on made-up devices, for trying it without a network, for testing and for screenshots. The
installer offers it ("start with demo data", or `--demo`). While it is on, every device with an address in a
documentation range (192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24) is answered by `demo.py` instead of the
network; other devices are polled as usual.

To run it on your computer (PowerShell, from the project folder):

```
$env:MONITOR_DB_PATH = "$PWD\demo-data\monitor.db"
$env:MONITOR_KEY_FILE = "$PWD\demo-data\vault.key"
py -3 demo.py seed
py -3 server.py
```

- The seed adds 16 made-up devices (router, switches, access points, NAS, hypervisor, servers, printer, UPS, a TV
  and two port or web checks) with groups, tags, a map layout and a week of history. It takes about half a minute.
- It refuses a database that already holds real devices or the demo set, and it creates no account: you create the
  first account in the browser as usual.
- Settings, **Demo data**, **Remove** deletes exactly what the seed made and turns demo mode off again.
