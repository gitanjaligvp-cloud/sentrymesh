"""Command line interface: python -m sentrymesh.cli <command>."""

import argparse
import getpass
from pathlib import Path
import secrets
import sys
import uuid

from sentrymesh.config import get_settings
from sentrymesh.db import get_db, init_db


def cmd_init_db(args) -> int:
    init_db()
    print(f"Database ready at {get_settings().db_path}")
    return 0


def cmd_create_admin(args) -> int:
    from sentrymesh.models.user import User

    init_db()
    s = get_settings()
    email = args.email or s.admin_email
    password = args.password or s.admin_password
    generated = False
    if not password:
        password, generated = secrets.token_urlsafe(16), True
    with get_db() as conn:
        existing = conn.execute("SELECT id FROM users WHERE email = ?;", (email,)).fetchone()
        if existing:
            print(f"User {email} already exists; nothing changed.")
            return 0
        User.create(email, password, "admin", conn)
    print(f"Admin {email} created.")
    if generated:
        print(f"Generated password (shown once): {password}")
    return 0


def cmd_scan(args) -> int:
    from sentrymesh.orchestrator import ScanOrchestrator

    init_db()
    job = ScanOrchestrator().execute_scan(str(uuid.uuid4()), scan_mode=args.mode)
    print(f"Scan {job.id}: {job.status}")
    with get_db() as conn:
        rows = conn.execute(
            """SELECT cr.rule_code, a.name, ap.evidence_level, ap.risk_score FROM attack_paths ap
               JOIN correlation_rules cr ON cr.id = ap.rule_id JOIN assets a ON a.id = ap.primary_asset_id
               WHERE ap.status = 'open' ORDER BY ap.risk_score DESC;"""
        ).fetchall()
    for r in rows:
        print(f"  {r['rule_code']:<3} {r['name']:<28} {r['evidence_level']:<13} {r['risk_score']:>5}")
    return 0 if job.status in ("completed", "partial") else 1


def cmd_replay_runtime(args) -> int:
    from sentrymesh.runtime.collector import replay_files

    init_db()
    s = get_settings()
    files = [Path(f) for f in (args.files or [Path(s.fixtures_dir) / "falco_events.jsonl", Path(s.fixtures_dir) / "audit_events.jsonl"])]
    results = replay_files(files)
    for r in results:
        print(f"  {r['event_type']:<12} upgraded={r['paths_upgraded']} runtime_paths={r['runtime_paths_created']} alerts={r['alerts_raised']}")
    print(f"Replayed {len(results)} events.")
    return 0


def cmd_serve(args) -> int:
    import uvicorn

    from sentrymesh.config import auth_bypass_active

    s = get_settings()
    if s.auth_disabled and not auth_bypass_active(s):
        print(
            f"[sentrymesh] SM_AUTH_DISABLED is ignored because SM_HOST={s.host!r} is not a loopback address. "
            "Login stays required.", file=sys.stderr)
    elif auth_bypass_active(s):
        print("[sentrymesh] WARNING: login is disabled (SM_AUTH_DISABLED=true). Local development only; "
              "requests from non-loopback clients are still rejected.", file=sys.stderr)
    uvicorn.run("sentrymesh.api.app:app", host=s.host, port=args.port or s.port)
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="sentrymesh", description="SentryMesh command line")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init-db", help="create tables and seed rules/techniques").set_defaults(func=cmd_init_db)

    p = sub.add_parser("create-admin", help="create the first admin user")
    p.add_argument("--email")
    p.add_argument("--password", help="avoid on shared machines; prefer SM_ADMIN_PASSWORD")
    p.set_defaults(func=cmd_create_admin)

    p = sub.add_parser("scan", help="run a scan synchronously")
    p.add_argument("--mode", choices=["fixtures", "live"])
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("replay-runtime", help="replay Falco/audit event files")
    p.add_argument("files", nargs="*")
    p.set_defaults(func=cmd_replay_runtime)

    p = sub.add_parser("serve", help="start the API server (127.0.0.1)")
    p.add_argument("--port", type=int)
    p.set_defaults(func=cmd_serve)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
