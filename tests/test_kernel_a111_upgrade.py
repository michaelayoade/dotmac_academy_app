"""Kernel a111 migrations 0032-0036 on the composed Academy lineage (production vector [0031, a0011]).

Two proofs: the offline ``upgrade 0031:0036 --sql`` statement set equals the committed
``tests/fixtures/expected-0036-ddl.json`` (the same file the D4 deploy packet checks on the host
before any downtime), and a real upgrade of a database at [0031, a0011] with seeded outbox rows
lands on [0036, a0011] with the intended catalogue and ACL posture.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from uuid import uuid4

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from tests.conftest import _superuser_url, _url_for

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = ROOT / "tests" / "fixtures" / "expected-0036-ddl.json"
FROM_REV, TO_REV = "0031_rate_limit_buckets", "0036_typed_claim_grant"
CLAIM_FN = "public.claim_outbox_batch_by_type(text, integer, integer, text[])"

LOG_LINE = re.compile(r"^(INFO|WARNING|WARN|ERROR|DEBUG|CRITICAL)\s+\[[A-Za-z0-9_.]+\]\s")
DOLLAR = re.compile(r"\$[A-Za-z_]*\$")


def split_ddl(sql: str) -> list[str]:
    """Statements of alembic ``--sql`` output (identical to the D4 packet's normaliser).

    Log lines and ``--`` comment lines are dropped; statements split on ``;`` outside single quotes and
    dollar-quoted bodies; whitespace is collapsed (case and every other character kept); BEGIN/COMMIT dropped.
    """
    body = "\n".join(ln for ln in sql.splitlines() if not LOG_LINE.match(ln) and not ln.strip().startswith("--"))
    out: list[str] = []
    cur: list[str] = []
    i, n = 0, len(body)
    while i < n:
        ch = body[i]
        if ch == "'":
            j = body.find("'", i + 1)
            while j != -1 and body[j + 1 : j + 2] == "'":
                j = body.find("'", j + 2)
            j = n - 1 if j == -1 else j
            cur.append(body[i : j + 1])
            i = j + 1
        elif ch == "$" and (m := DOLLAR.match(body, i)):
            j = body.find(m.group(0), m.end())
            j = n if j == -1 else j + len(m.group(0))
            cur.append(body[i:j])
            i = j
        elif ch == ";":
            out.append("".join(cur))
            cur = []
            i += 1
        else:
            cur.append(ch)
            i += 1
    out.append("".join(cur))
    stmts = [" ".join(s.split()) for s in out]
    return [s for s in stmts if s and not re.fullmatch(r"(?i)begin|commit", s)]


def test_offline_ddl_for_0031_to_0036_equals_the_committed_expected_set():
    env = {k: v for k, v in os.environ.items() if k not in {"MIGRATION_DATABASE_URL"}}
    dummy = "postgresql+psycopg://app_admin@192.0.2.1:1/academy"
    env.update({"MIGRATION_DATABASE_URL": dummy, "DATABASE_URL": dummy, "PLATFORM_DATABASE_URL": dummy})
    result = subprocess.run(  # noqa: S603 - fixed interpreter and constant arguments
        [sys.executable, "-m", "alembic", "-c", "alembic.ini", "upgrade", f"{FROM_REV}:{TO_REV}", "--sql"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stderr[-1500:]
    got = split_ddl(result.stdout)
    want = json.loads(EXPECTED.read_text())["expected_ordered"]
    assert [hashlib.sha256(s.encode()).hexdigest() for s in got] == [w["sha256"] for w in want]
    assert got == [w["normalised"] for w in want]


def _versions(conn):
    return conn.scalars(text("SELECT version_num FROM public.alembic_version ORDER BY version_num")).all()


def test_online_upgrade_0031_to_0036_with_seeded_outbox_rows(monkeypatch):
    from app.migration_cli import main

    # Refuse anything but a disposable loopback CI/test server, before CREATE.
    assert os.getenv("CI") == "true"
    superuser = _superuser_url()
    base = make_url(superuser)
    assert (base.drivername, base.host, base.database, base.username) == (
        "postgresql+psycopg",
        "127.0.0.1",
        "academy_v2_ci",
        "postgres",
    )
    assert base.password is None and not base.query
    name = f"academy_v2_a111_{uuid4().hex}"
    assert re.fullmatch(r"academy_v2_a111_[0-9a-f]{32}", name)
    server = create_engine(superuser, isolation_level="AUTOCOMMIT")
    setup = admin = None
    created = False
    try:
        with server.connect() as conn:
            conn.execute(text(f'CREATE DATABASE "{name}"'))
            created = True
        setup = create_engine(_url_for(superuser, name), isolation_level="AUTOCOMMIT")
        with setup.connect() as conn:
            conn.execute(text("ALTER SCHEMA public OWNER TO app_admin"))
            conn.execute(text(f'GRANT CREATE ON DATABASE "{name}" TO app_admin'))
            conn.execute(text(f'GRANT CONNECT ON DATABASE "{name}" TO app_user, platform_api, academy_lab_worker'))
        admin_url = _url_for(superuser, name, user="app_admin")
        admin = create_engine(admin_url)
        with monkeypatch.context() as migration_env:
            migration_env.setenv("MIGRATION_DATABASE_URL", admin_url)
            main(["upgrade", FROM_REV])
            main(["upgrade", "a0011_oidc_login_states"])
            with admin.begin() as conn:
                assert _versions(conn) == [FROM_REV, "a0011_oidc_login_states"]
                tenant = uuid4()
                conn.execute(
                    text("INSERT INTO public.tenants (id, slug, name) VALUES (:id, :slug, 'Outbox Tenant')"),
                    {"id": tenant, "slug": tenant.hex},
                )
                for status in ("pending", "pending", "claimed", "sent"):
                    conn.execute(
                        text(
                            "INSERT INTO public.outbox_events (id, tenant_id, event_type, payload, status) "
                            "VALUES (:id, :tenant, 'seed.event', '{}', :status)"
                        ),
                        {"id": uuid4(), "tenant": tenant, "status": status},
                    )
                assert not conn.scalar(text("SELECT to_regclass('public.communication_dispatches') IS NOT NULL"))
                assert not conn.scalar(text("SELECT to_regprocedure(:fn) IS NOT NULL"), {"fn": CLAIM_FN})

            main(["upgrade", TO_REV])

        with admin.connect() as conn:
            assert _versions(conn) == [TO_REV, "a0011_oidc_login_states"]
            assert conn.scalar(text("SELECT count(*) FROM public.outbox_events")) == 4  # seeded rows untouched
            # 0035: SECURITY DEFINER function owned by app_admin, empty search_path, EXECUTE only outbox_dispatcher.
            fn = conn.execute(
                text(
                    "SELECT pg_get_userbyid(p.proowner), p.prosecdef, p.proconfig::text FROM pg_proc p "
                    "WHERE p.oid = to_regprocedure(:fn)"
                ),
                {"fn": CLAIM_FN},
            ).one()
            assert fn[0] == "app_admin" and fn[1] is True
            assert "search_path=" in fn[2] and "search_path=public" not in fn[2]
            grantees = conn.scalars(
                text(
                    "SELECT COALESCE(NULLIF(pg_get_userbyid(a.grantee), ''), 'PUBLIC') FROM pg_proc p, "
                    "LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a "
                    "WHERE p.oid = to_regprocedure(:fn) AND a.privilege_type = 'EXECUTE' ORDER BY 1"
                ),
                {"fn": CLAIM_FN},
            ).all()
            assert "PUBLIC" not in grantees and "outbox_dispatcher" in grantees
            assert not conn.scalar(text("SELECT has_function_privilege('app_user', :fn, 'EXECUTE')"), {"fn": CLAIM_FN})
            assert conn.scalar(
                text("SELECT has_function_privilege('outbox_dispatcher', :fn, 'EXECUTE')"), {"fn": CLAIM_FN}
            )
            assert (
                conn.scalar(
                    text("SELECT count(*) FROM pg_indexes WHERE schemaname = 'public' AND indexname = :i"),
                    {"i": "ix_outbox_events_type_available"},
                )
                == 1
            )
            # 0033/0034: receipts append-only for app_user and platform_api.
            for role in ("app_user", "platform_api"):
                for privilege in ("UPDATE", "DELETE"):
                    assert not conn.scalar(
                        text("SELECT has_table_privilege(:r, 'public.communication_deliveries', :p)"),
                        {"r": role, "p": privilege},
                    ), (role, privilege)
            # 0032: the new table is tenant-isolated with FORCE RLS, no PUBLIC access.
            posture = conn.execute(
                text(
                    "SELECT pg_get_userbyid(relowner), relrowsecurity, relforcerowsecurity FROM pg_class "
                    "WHERE oid = to_regclass('public.communication_dispatches')"
                )
            ).one()
            assert tuple(posture) == ("app_admin", True, True)
            assert (
                conn.scalar(
                    text(
                        "SELECT count(*) FROM pg_class c, LATERAL aclexplode(COALESCE(c.relacl, acldefault('r', c.relowner))) a "
                        "WHERE c.oid = to_regclass('public.communication_dispatches') AND a.grantee = 0"
                    )
                )
                == 0
            )
            assert conn.scalar(
                text("SELECT has_table_privilege('app_user', 'public.communication_dispatches', 'SELECT')")
            )
            assert not conn.scalar(
                text("SELECT has_table_privilege('app_user', 'public.communication_dispatches', 'DELETE')")
            )
    finally:
        try:
            for engine in (admin, setup):
                if engine is not None:
                    engine.dispose()
            if created:
                with server.connect() as conn:
                    conn.execute(
                        text(
                            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                            "WHERE datname = :name AND pid <> pg_backend_pid()"
                        ),
                        {"name": name},
                    )
                    conn.execute(text(f'DROP DATABASE "{name}"'))
        finally:
            server.dispose()
