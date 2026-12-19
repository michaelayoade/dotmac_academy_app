"""Kernel a112 (migration 0037) on the composed Academy lineage, with Academy a0012 and a0013.

Live-shaped starting states are built with explicit targets: kernel ``0036_typed_claim_grant`` plus one of
``a0011``, ``a0012`` or ``a0013``. ``upgrade heads`` must then reach exactly
``[0037_definer_search_path_pg_temp, a0013_prerequisite_requests]``. Nothing here stamps, deletes version rows or
runs a downgrade.

Proofs (T1-T7, T9, T10; T8 lives in ``tests/test_issue2_bootstrap.py``):

- T1 live-shaped upgrades, T2 catalogue read straight from the system catalogues;
- T3 migration graph: no Academy or Learning revision has 0036 or 0037 as an ancestor (no overlap refusal);
- T4 fresh database converges on the same catalogue; T5 all-or-nothing under a lock;
- T6 offline SQL equals the committed fixtures; T7 the relay functions still claim and settle;
- T9 request-limit bucketing by route; T10 lab polling resumes after a refused poll.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

from tests.conftest import _scoped, _superuser_url, _url_for
from tests.test_kernel_a111_upgrade import split_ddl

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"
KERNEL_BASE = "0036_typed_claim_grant"
KERNEL_HEAD = "0037_definer_search_path_pg_temp"
ACADEMY_HEAD = "a0013_prerequisite_requests"
FINAL_STAMPS = sorted([KERNEL_HEAD, ACADEMY_HEAD])
START = {
    "a0011": ("a0011_oidc_login_states", [KERNEL_BASE, "a0011_oidc_login_states"]),
    "a0012": ("a0012_activation_definer_pgtemp", [KERNEL_BASE, "a0012_activation_definer_pgtemp"]),
    "a0013": (ACADEMY_HEAD, [KERNEL_BASE, ACADEMY_HEAD]),
}
PIN = ["search_path=pg_catalog, pg_temp"]
RELAY_SIGS = (
    "public.claim_outbox_batch(text, integer, integer)",
    "public.settle_outbox_event(uuid, text, text, timestamptz, integer, text)",
    "public.claim_outbox_batch_by_type(text, integer, integer, text[])",
    "public.claim_platform_outbox_batch(text, integer, integer)",
    "public.settle_platform_outbox_event(uuid, text, text, timestamptz, integer, text)",
)
TENANT_HELPER = "public.app_current_tenant_id()"
GUARD = "public.communication_dispatches_guard()"
ACTIVATE = "public.activate_eligible_facilitator_nominations(uuid,uuid,uuid,uuid,integer,uuid)"


def _norm(value: str) -> str:
    return " ".join(value.split())


# --------------------------------------------------------------------------------------------------------------------
# Disposable database plumbing (same guards as the a111 test: loopback CI server only, created and dropped here).
# --------------------------------------------------------------------------------------------------------------------


class _Db:
    def __init__(self, name: str, superuser: str, admin_url: str, admin):
        self.name = name
        self.superuser = superuser
        self.admin_url = admin_url
        self.admin = admin


@contextmanager
def _disposable_database():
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
    name = f"academy_v2_a112_{uuid4().hex}"
    assert re.fullmatch(r"academy_v2_a112_[0-9a-f]{32}", name)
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
        yield _Db(name, superuser, admin_url, admin)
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


def _migrate(db: _Db, monkeypatch, *revisions: str, pgoptions: str | None = None) -> None:
    from app.migration_cli import main

    with monkeypatch.context() as env:
        env.setenv("MIGRATION_DATABASE_URL", db.admin_url)
        if pgoptions is not None:
            env.setenv("PGOPTIONS", pgoptions)
        for revision in revisions:
            main(["upgrade", revision])


def _versions(conn) -> list[str]:
    return list(conn.scalars(text("SELECT version_num FROM public.alembic_version ORDER BY version_num")).all())


def _build_state(db: _Db, monkeypatch, key: str) -> None:
    target, expected = START[key]
    _migrate(db, monkeypatch, KERNEL_BASE, target)
    with db.admin.connect() as conn:
        assert _versions(conn) == sorted(expected)


def _seed(db: _Db) -> dict:
    ids = {name: uuid4() for name in ("tenant", "person", "course", "cohort")}
    with db.admin.begin() as conn:
        _scoped(conn, ids["tenant"])
        conn.execute(
            text("INSERT INTO public.tenants (id, slug, name) VALUES (:id, :slug, 'Upgrade Tenant')"),
            {"id": ids["tenant"], "slug": ids["tenant"].hex},
        )
        conn.execute(
            text(
                "INSERT INTO public.parties (id, tenant_id, party_type, display_name) VALUES (:p, :t, 'person', 'Seed')"
            ),
            {"p": ids["person"], "t": ids["tenant"]},
        )
        conn.execute(
            text(
                "INSERT INTO mod_learning.courses (id, tenant_id, slug, title, discipline, source_ref, status, listed) "
                "VALUES (:c, :t, :s, 'Course', 'engineering', 'source', 'published', false)"
            ),
            {"c": ids["course"], "t": ids["tenant"], "s": ids["course"].hex},
        )
        conn.execute(
            text(
                "INSERT INTO mod_learning.cohorts (id, tenant_id, name, discipline) VALUES (:h, :t, 'Cohort', 'engineering')"
            ),
            {"h": ids["cohort"], "t": ids["tenant"]},
        )
        for status in ("pending", "pending", "claimed", "sent"):
            conn.execute(
                text(
                    "INSERT INTO public.outbox_events (id, tenant_id, event_type, payload, status) "
                    "VALUES (:id, :tenant, 'seed.event', '{}', :status)"
                ),
                {"id": uuid4(), "tenant": ids["tenant"], "status": status},
            )
        for status in ("pending", "pending", "sent"):
            conn.execute(
                text(
                    "INSERT INTO public.platform_outbox_events (id, event_type, status) VALUES (:id, 'seed.platform', :s)"
                ),
                {"id": uuid4(), "s": status},
            )
    return ids


def _seed_rows(db: _Db, ids: dict) -> list:
    queries = (
        "SELECT id, status, leased_by, attempts FROM public.outbox_events ORDER BY id",
        "SELECT id, status, leased_by, attempts FROM public.platform_outbox_events ORDER BY id",
    )
    scoped = (
        "SELECT id, slug FROM public.tenants WHERE id = :t",
        "SELECT id, display_name FROM public.parties WHERE tenant_id = :t",
        "SELECT id, slug FROM mod_learning.courses WHERE tenant_id = :t",
        "SELECT id, name FROM mod_learning.cohorts WHERE tenant_id = :t",
    )
    out = []
    with db.admin.begin() as conn:
        _scoped(conn, ids["tenant"])
        for query in queries:
            out.append([tuple(row) for row in conn.execute(text(query))])
        for query in scoped:
            out.append([tuple(row) for row in conn.execute(text(query), {"t": ids["tenant"]})])
    return out


# --------------------------------------------------------------------------------------------------------------------
# Catalogue readers (system catalogues only).
# --------------------------------------------------------------------------------------------------------------------

FUNCTION_SQL = (
    "SELECT pg_catalog.pg_get_userbyid(p.proowner), p.prosecdef, p.proconfig, p.prosrc, p.provolatile, p.xmin::text, "
    "EXISTS (SELECT 1 FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) a "
    "WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'), "
    "ARRAY(SELECT DISTINCT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END "
    "FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) a "
    "WHERE a.privilege_type = 'EXECUTE' ORDER BY 1) "
    "FROM pg_catalog.pg_proc p WHERE p.oid = pg_catalog.to_regprocedure(:sig)"
)


def _function(conn, signature: str) -> dict:
    row = conn.execute(text(FUNCTION_SQL), {"sig": signature}).one()
    return {
        "owner": row[0],
        "definer": row[1],
        "config": list(row[2]) if row[2] is not None else None,
        "body": _norm(row[3]),
        "volatility": row[4],
        "xmin": row[5],
        "public_execute": row[6],
        "grantees": list(row[7]),
    }


def _relay_grants(conn) -> dict[str, list[str]]:
    return {sig: _function(conn, sig)["grantees"] for sig in RELAY_SIGS}


TABLE_SQL = (
    "SELECT pg_catalog.pg_get_userbyid(c.relowner), c.relrowsecurity, c.relforcerowsecurity, "
    "(SELECT count(*) FROM pg_catalog.aclexplode(COALESCE(c.relacl, pg_catalog.acldefault('r', c.relowner))) a "
    "WHERE a.grantee = 0) "
    "FROM pg_catalog.pg_class c WHERE c.oid = pg_catalog.to_regclass(:name)"
)
TABLE_ROLES = ("app_user", "platform_api", "academy_lab_worker", "outbox_dispatcher", "platform_outbox_dispatcher")
TABLE_PRIVILEGES = ("SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER")
EXPECTED_TABLE_PRIVILEGES = {
    "public.prerequisite_placements": {"app_user": {"SELECT", "INSERT"}},
    "public.prerequisite_requests": {"app_user": {"SELECT", "INSERT", "UPDATE"}},
}


def _table(conn, name: str) -> dict:
    owner, rls, forced, public_acl = conn.execute(text(TABLE_SQL), {"name": name}).one()
    granted = {
        role: {
            privilege
            for privilege in TABLE_PRIVILEGES
            if conn.scalar(
                text("SELECT pg_catalog.has_table_privilege(:r, pg_catalog.to_regclass(:n), :p)"),
                {"r": role, "n": name, "p": privilege},
            )
        }
        for role in TABLE_ROLES
    }
    policies = sorted(
        tuple(row)
        for row in conn.execute(
            text(
                "SELECT policyname, cmd, qual, with_check FROM pg_catalog.pg_policies "
                "WHERE schemaname || '.' || tablename = :n"
            ),
            {"n": name},
        )
    )
    return {
        "owner": owner,
        "rls": rls,
        "forced": forced,
        "public_acl": public_acl,
        "privileges": granted,
        "policies": policies,
    }


def _expected_bodies() -> dict[str, str]:
    """Function bodies written by 0037, taken from the committed offline-SQL fixture."""
    bodies: dict[str, str] = {}
    for entry in json.loads((FIXTURES / "expected-0037-ddl.json").read_text())["expected_ordered"]:
        statement = entry["normalised"]
        header = re.match(r"CREATE OR REPLACE FUNCTION (public\.\w+)\(", statement)
        if header is None:
            continue
        name = header.group(1).split(".", 1)[1]
        body = re.search(r"\$fn\$ (.*) \$fn\$$", statement) or re.search(r"\$\$ (.*) \$\$$", statement)
        assert body is not None, name
        bodies[name] = body.group(1)
    assert set(bodies) == {
        "claim_outbox_batch",
        "settle_outbox_event",
        "claim_outbox_batch_by_type",
        "claim_platform_outbox_batch",
        "settle_platform_outbox_event",
        "app_current_tenant_id",
    }
    return bodies


def _assert_catalogue(conn, grants_before: dict[str, list[str]] | None) -> None:
    """Every row of plan section 6.4 except the database TEMP row."""
    assert _versions(conn) == FINAL_STAMPS
    bodies = _expected_bodies()
    for sig in RELAY_SIGS:
        fn = _function(conn, sig)
        name = sig.split("(")[0].split(".")[1]
        assert fn["definer"] is True, sig
        assert fn["owner"] == "app_admin", sig
        assert fn["config"] == PIN, (sig, fn["config"])
        assert fn["body"] == bodies[name], sig
        assert fn["public_execute"] is False, sig
        if grants_before is not None:
            assert fn["grantees"] == grants_before[sig], (sig, "grants changed")
    tenant = _function(conn, TENANT_HELPER)
    assert tenant["definer"] is False and tenant["volatility"] == "s" and tenant["config"] is None
    assert tenant["body"] == bodies["app_current_tenant_id"]
    guard = _function(conn, GUARD)
    assert guard["owner"] == "app_admin" and guard["config"] == PIN
    activate = _function(conn, ACTIVATE)
    assert activate["config"] == PIN and activate["public_execute"] is False
    assert set(activate["grantees"]) == {"app_admin", "app_user", "platform_api"}
    assert not conn.scalar(
        text(
            "SELECT pg_catalog.has_function_privilege('academy_lab_worker', pg_catalog.to_regprocedure(:s), 'EXECUTE')"
        ),
        {"s": ACTIVATE},
    )
    for name, expected in EXPECTED_TABLE_PRIVILEGES.items():
        table = _table(conn, name)
        assert (table["owner"], table["rls"], table["forced"], table["public_acl"]) == ("app_admin", True, True, 0), (
            name
        )
        for role in TABLE_ROLES:
            assert table["privileges"][role] == expected.get(role, set()), (name, role)
        assert len(table["policies"]) == 1 and table["policies"][0][1] == "ALL", name


def _catalogue_snapshot(conn) -> dict:
    return {
        "stamps": _versions(conn),
        "functions": {
            sig: {k: v for k, v in _function(conn, sig).items() if k != "xmin"}
            for sig in (*RELAY_SIGS, TENANT_HELPER, GUARD, ACTIVATE)
        },
        "tables": {name: _table(conn, name) for name in EXPECTED_TABLE_PRIVILEGES},
    }


def _assert_old_state(conn) -> None:
    """The starting state really has the pre-0037 definitions, so a pass cannot come from an already updated database."""
    for sig in RELAY_SIGS:
        config = _function(conn, sig)["config"]
        assert config is not None and "pg_temp" not in " ".join(config), (sig, config)
    helper = _function(conn, TENANT_HELPER)
    assert "pg_catalog.current_setting" not in helper["body"] and "pg_catalog.uuid" not in helper["body"]
    assert _function(conn, GUARD)["config"] is None


# --------------------------------------------------------------------------------------------------------------------
# T1 + T2: live-shaped upgrades and catalogue
# --------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("state", ["a0011", "a0012", "a0013"])
def test_t1_t2_live_shaped_upgrade_reaches_the_final_heads_and_catalogue(monkeypatch, state):
    with _disposable_database() as db:
        _build_state(db, monkeypatch, state)
        ids = _seed(db)
        with db.admin.connect() as conn:
            _assert_old_state(conn)
            grants_before = _relay_grants(conn)
        rows_before = _seed_rows(db, ids)

        _migrate(db, monkeypatch, "heads")

        with db.admin.connect() as conn:
            _assert_catalogue(conn, grants_before)
            xmin_after_first = {sig: _function(conn, sig)["xmin"] for sig in (*RELAY_SIGS, TENANT_HELPER, GUARD)}
        assert _seed_rows(db, ids) == rows_before  # seeded rows untouched

        _migrate(db, monkeypatch, "heads")  # a second run does nothing
        with db.admin.connect() as conn:
            assert _versions(conn) == FINAL_STAMPS
            assert {sig: _function(conn, sig)["xmin"] for sig in xmin_after_first} == xmin_after_first
        assert _seed_rows(db, ids) == rows_before


# --------------------------------------------------------------------------------------------------------------------
# T3: no overlap
# --------------------------------------------------------------------------------------------------------------------


def test_t3_no_academy_or_learning_revision_has_kernel_0036_or_0037_as_an_ancestor():
    from alembic.script import ScriptDirectory

    from app.migration_graph import ordinary_migration_config

    script = ScriptDirectory.from_config(ordinary_migration_config())

    def parents(revision: str) -> list[str]:
        rev = script.get_revision(revision)
        out: list[str] = []
        for value in (rev.down_revision, rev.dependencies):
            if value is None:
                continue
            out.extend([value] if isinstance(value, str) else list(value))
        return out

    def ancestors(revision: str) -> set[str]:
        seen: set[str] = set()
        stack = parents(revision)
        while stack:
            current = stack.pop()
            if current in seen:
                continue
            seen.add(current)
            stack.extend(parents(current))
        return seen

    every = set(script.get_heads())
    for head in list(every):
        every |= ancestors(head)
    revisions = sorted(every)

    forbidden = {KERNEL_BASE, KERNEL_HEAD}
    not_kernel = [rev for rev in revisions if not re.match(r"^\d{4}_", rev)]
    assert ACADEMY_HEAD in not_kernel and any(rev.startswith("lr_") for rev in not_kernel)
    for revision in not_kernel:
        overlap = ancestors(revision) & forbidden
        assert not overlap, (
            f"{revision} has kernel {sorted(overlap)} as an ancestor: a live overlap would result "
            "(Alembic refuses to run with a current revision that is an ancestor of another)"
        )
    heads = set(script.get_heads())
    assert {KERNEL_HEAD, ACADEMY_HEAD} <= heads
    assert heads - {KERNEL_HEAD, ACADEMY_HEAD} <= {"lr_0012_completion_capability"}


# --------------------------------------------------------------------------------------------------------------------
# T4: fresh database converges
# --------------------------------------------------------------------------------------------------------------------


def test_t4_fresh_database_matches_the_live_shaped_catalogue(monkeypatch):
    with _disposable_database() as fresh:
        _migrate(fresh, monkeypatch, "heads")
        with fresh.admin.connect() as conn:
            _assert_catalogue(conn, None)
            fresh_snapshot = _catalogue_snapshot(conn)
    with _disposable_database() as live:
        _build_state(live, monkeypatch, "a0011")
        _migrate(live, monkeypatch, "heads")
        with live.admin.connect() as conn:
            live_snapshot = _catalogue_snapshot(conn)
    assert fresh_snapshot == live_snapshot


# --------------------------------------------------------------------------------------------------------------------
# T5: all or nothing
# --------------------------------------------------------------------------------------------------------------------


def test_t5_a_lock_stops_the_whole_upgrade_and_the_rerun_succeeds(monkeypatch):
    with _disposable_database() as db:
        _build_state(db, monkeypatch, "a0011")
        with db.admin.connect() as conn:
            before = {sig: _function(conn, sig) for sig in (*RELAY_SIGS, TENANT_HELPER, GUARD)}
        holder = db.admin.connect()
        transaction = holder.begin()
        try:
            holder.execute(text("LOCK TABLE public.parties IN ACCESS EXCLUSIVE MODE"))
            with pytest.raises(Exception, match=r"(?i)lock timeout"):
                _migrate(db, monkeypatch, "heads", pgoptions="-c lock_timeout=500ms")
        finally:
            transaction.rollback()
            holder.close()
        with db.admin.connect() as conn:
            assert _versions(conn) == sorted(START["a0011"][1])
            assert {sig: _function(conn, sig) for sig in before} == before  # bodies, pins and xmin unchanged
        _migrate(db, monkeypatch, "heads")
        with db.admin.connect() as conn:
            _assert_catalogue(conn, None)


# --------------------------------------------------------------------------------------------------------------------
# T6: offline SQL equals the fixtures
# --------------------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("fixture", "start", "end"),
    [
        ("expected-0037-ddl.json", KERNEL_BASE, KERNEL_HEAD),
        ("expected-a0013-ddl.json", "a0012_activation_definer_pgtemp", ACADEMY_HEAD),
    ],
)
def test_t6_offline_sql_equals_the_committed_fixture(fixture, start, end):
    env = {k: v for k, v in os.environ.items() if k not in {"MIGRATION_DATABASE_URL"}}
    dummy = "postgresql+psycopg://app_admin@192.0.2.1:1/academy"
    env.update({"MIGRATION_DATABASE_URL": dummy, "DATABASE_URL": dummy, "PLATFORM_DATABASE_URL": dummy})
    result = subprocess.run(  # noqa: S603 - fixed interpreter and constant arguments
        [sys.executable, "-m", "alembic", "-c", "alembic.ini", "upgrade", f"{start}:{end}", "--sql"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    assert result.returncode == 0, result.stderr[-1500:]
    got = split_ddl(result.stdout)
    want = json.loads((FIXTURES / fixture).read_text())["expected_ordered"]
    assert [hashlib.sha256(s.encode()).hexdigest() for s in got] == [w["sha256"] for w in want]
    assert got == [w["normalised"] for w in want]


# --------------------------------------------------------------------------------------------------------------------
# T7: the relay functions still work for the dispatcher roles
# --------------------------------------------------------------------------------------------------------------------


def test_t7_dispatcher_roles_claim_and_settle_after_the_upgrade(monkeypatch):
    with _disposable_database() as db:
        _build_state(db, monkeypatch, "a0011")
        ids = _seed(db)
        _migrate(db, monkeypatch, "heads")
        engine = create_engine(_url_for(db.superuser, db.name))
        try:
            for role, claim, settle, table in (
                ("outbox_dispatcher", "claim_outbox_batch", "settle_outbox_event", "outbox_events"),
                (
                    "platform_outbox_dispatcher",
                    "claim_platform_outbox_batch",
                    "settle_platform_outbox_event",
                    "platform_outbox_events",
                ),
            ):
                with engine.begin() as conn:
                    conn.execute(text(f"SET LOCAL ROLE {role}"))
                    claimed = conn.execute(
                        text(f"SELECT id, status, leased_by FROM public.{claim}('worker-1', 10, 60)")  # noqa: S608
                    ).all()
                    assert len(claimed) == 2 and {row.status for row in claimed} == {"claimed"}
                    assert {row.leased_by for row in claimed} == {"worker-1"}
                    first = claimed[0].id
                    assert (
                        conn.scalar(
                            text(
                                f"SELECT public.{settle}(CAST(:id AS uuid), 'worker-1', 'sent', "
                                "CAST(NULL AS timestamptz), 1, CAST(NULL AS text))"
                            ),
                            {"id": first},
                        )
                        is True
                    )
                    # A different worker cannot settle a lease it does not hold.
                    assert (
                        conn.scalar(
                            text(
                                f"SELECT public.{settle}(CAST(:id AS uuid), 'worker-2', 'sent', "
                                "CAST(NULL AS timestamptz), 1, CAST(NULL AS text))"
                            ),
                            {"id": claimed[1].id},
                        )
                        is False
                    )
                with engine.begin() as conn:
                    status = conn.scalar(
                        text(f"SELECT status FROM public.{table} WHERE id = :id"),  # noqa: S608
                        {"id": first},
                    )
                    assert status == "sent"
            # By-type claim: two fresh pending events of different types; only the requested type is returned.
            wanted, other = uuid4(), uuid4()
            with db.admin.begin() as conn:
                _scoped(conn, ids["tenant"])
                for event_id, event_type in ((wanted, "seed.event"), (other, "other.event")):
                    conn.execute(
                        text(
                            "INSERT INTO public.outbox_events (id, tenant_id, event_type, payload, status) "
                            "VALUES (:id, :tenant, :type, '{}', 'pending')"
                        ),
                        {"id": event_id, "tenant": ids["tenant"], "type": event_type},
                    )
            with engine.begin() as conn:
                conn.execute(text("SET LOCAL ROLE outbox_dispatcher"))
                typed = conn.execute(
                    text(
                        "SELECT id, event_type FROM "
                        "public.claim_outbox_batch_by_type('worker-3', 10, 60, ARRAY['seed.event'])"
                    )
                ).all()
            assert [(row.id, row.event_type) for row in typed] == [(wanted, "seed.event")]
            with engine.begin() as conn:
                state = dict(
                    conn.execute(
                        text("SELECT id, status FROM public.outbox_events WHERE id = ANY(:ids)"),
                        {"ids": [wanted, other]},
                    ).all()
                )
            assert state == {wanted: "claimed", other: "pending"}
        finally:
            engine.dispose()


# --------------------------------------------------------------------------------------------------------------------
# T9: request limits group by route
# --------------------------------------------------------------------------------------------------------------------


def _limiter_key(app, path: str, method: str = "GET") -> str:
    from dotmac_kernel.middleware.rate_limit import _rate_limit_key  # the limiter's own key function
    from starlette.requests import Request

    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [],
        "client": ("192.0.2.10", 50000),
        "server": ("testserver", 80),
        "scheme": "http",
        "root_path": "",
        "app": app,
    }
    return _rate_limit_key(Request(scope))


def test_t9_limiter_groups_routes_mounted_with_include_router_by_template():
    """Routes added with ``include_router`` (how Academy's routes are mounted) are bucketed by template.

    A route declared directly on the app carries its own path, so it would pass on any kernel. The entry
    FastAPI 0.140 puts in ``app.routes`` for an included router has no path of its own, which is the case the
    limiter has to resolve through the effective routes.
    """
    from fastapi import APIRouter, FastAPI

    router = APIRouter()

    @router.get("/labs/instances/{instance_id}/status")
    def status(instance_id: str):
        return {}

    @router.get("/labs/operations/{operation_id}")
    def operation(operation_id: str):
        return {}

    @router.get("/login")
    def login():
        return {}

    app = FastAPI()
    app.include_router(router)
    served = {"/labs/instances/{instance_id}/status", "/labs/operations/{operation_id}", "/login"}
    included = [r for r in app.routes if callable(getattr(r, "effective_route_contexts", None))]
    assert included, "include_router must leave an included-router entry in app.routes"
    assert all(not getattr(r, "path", None) for r in included)
    assert not [r for r in app.routes if getattr(r, "path", None) in served]

    a = _limiter_key(app, f"/labs/instances/{uuid4()}/status")
    b = _limiter_key(app, f"/labs/instances/{uuid4()}/status")
    other = _limiter_key(app, f"/labs/operations/{uuid4()}")
    assert a == b  # two ids on one route share a count
    assert a != other  # different routes do not
    assert a.endswith(":/labs/instances/{instance_id}/status")
    assert _limiter_key(app, "/login") == _limiter_key(app, "/login")  # a fixed path is unchanged
    assert _limiter_key(app, "/login").endswith(":/login")


_REAL_APP_KEYS = """
import json

from dotmac_kernel.middleware.rate_limit import _rate_limit_key
from starlette.requests import Request

from app.main import app


def key(path, method="GET"):
    scope = {
        "type": "http", "method": method, "path": path, "raw_path": path.encode(), "query_string": b"",
        "headers": [], "client": ("192.0.2.10", 50000), "server": ("testserver", 80), "scheme": "http",
        "root_path": "", "app": app,
    }
    return _rate_limit_key(Request(scope))


ids = ["11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"]
out = {
    "status": [key(f"/labs/instances/{i}/status") for i in ids],
    "operation": [key(f"/labs/operations/{i}") for i in ids],
    "console": [key(f"/labs/instances/{i}/console/{n}") for i, n in zip(ids, ("r1", "r2"), strict=True)],
    "webfig": [key(f"/labs/instances/{i}/console/r1/{s}") for i, s in zip(ids, ("a/b.js", "c"), strict=True)],
    "login": [key("/auth/login", "POST"), key("/auth/login", "POST")],
}
print("KEYS-JSON" + json.dumps(out))
"""


def test_t9_real_composed_app_groups_lab_routes_by_template():
    from tests.test_production_boot import _run

    result = _run(_REAL_APP_KEYS)
    assert result.returncode == 0, result.stderr[-2000:]
    line = next(ln for ln in result.stdout.splitlines() if ln.startswith("KEYS-JSON"))
    keys = json.loads(line[len("KEYS-JSON") :])
    for name, template in (
        ("status", ":/labs/instances/{instance_id}/status"),
        ("operation", ":/labs/operations/{operation_id}"),
        ("console", ":/labs/instances/{instance_id}/console/{node}"),
        ("webfig", ":/labs/instances/{instance_id}/console/{node}/{subpath:path}"),
    ):
        first, second = keys[name]
        assert first == second, f"{name}: two ids must share one count"
        assert first.endswith(template), (name, first)
    assert len({keys[name][0] for name in ("status", "operation", "console", "webfig")}) == 4  # distinct routes
    assert keys["login"][0] == keys["login"][1] and keys["login"][0].endswith(":/auth/login")


# --------------------------------------------------------------------------------------------------------------------
# T10: lab polling resumes once after a refused poll
# --------------------------------------------------------------------------------------------------------------------

_POLL_HARNESS = r"""
const assert = require('assert');
const fs = require('fs');
const vm = require('vm');
const listeners = {};
const timers = [];
const cleared = [];
const triggered = [];
let randomValue = 0.5;
function poller(connected) {
  return {nodeType: 1, isConnected: connected !== false, hasAttribute: (n) => n === 'data-lab-poll'};
}
const plain = {nodeType: 1, isConnected: true, hasAttribute: () => false};
const context = {
  document: {body: {addEventListener: (name, cb) => { listeners[name] = cb; }}},
  setTimeout: (cb, delay) => { timers.push({cb, delay, id: timers.length + 1, live: true}); return timers.length; },
  clearTimeout: (id) => { cleared.push(id); timers[id - 1].live = false; },
  htmx: {trigger: (elt, name) => { triggered.push([elt, name]); }},
  Math: Object.assign(Object.create(Math), {random: () => randomValue}),
};
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), context);
const response = (status, retryAfter) => ({status, getResponseHeader: (h) => (h === 'Retry-After' ? retryAfter : null)});
const live = () => timers.filter((t) => t.live);
const fire = (t) => { t.live = false; t.cb(); };

// A refused poll with Retry-After: one timer, honoured plus jitter.
const el = poller();
listeners['htmx:responseError']({detail: {elt: el, xhr: response(429, '7')}});
assert.strictEqual(live().length, 1);
assert.strictEqual(live()[0].delay, 7500);
// Further failures while one timer is pending do not multiply it.
listeners['htmx:responseError']({detail: {elt: el, xhr: response(429, '7')}});
listeners['htmx:sendError']({detail: {elt: el}});
listeners['htmx:timeout']({detail: {elt: el}});
assert.strictEqual(live().length, 1);
// The timer resumes polling exactly once.
fire(live()[0]);
assert.strictEqual(triggered.length, 1);
assert.strictEqual(triggered[0][0], el);
assert.strictEqual(triggered[0][1], 'lab-poll-retry');
assert.strictEqual(live().length, 0);
// A second refusal schedules again (it resumes, it does not stop for good).
listeners['htmx:responseError']({detail: {elt: el, xhr: response(429, null)}});
assert.strictEqual(live().length, 1);
assert.strictEqual(live()[0].delay, 5500);  // default delay plus jitter
fire(live()[0]);
assert.strictEqual(triggered.length, 2);

// Bounds: minimum 2 s, maximum 60 s (jitter never pushes past the maximum).
for (const [header, want] of [['0', 2500], ['1', 2500], ['3600', 60000], ['soon', 5500]]) {
  const e = poller();
  listeners['htmx:responseError']({detail: {elt: e, xhr: response(429, header)}});
  assert.strictEqual(live()[live().length - 1].delay, want, header);
  fire(live()[live().length - 1]);
}
randomValue = 0.999;
const jittered = poller();
listeners['htmx:sendError']({detail: {elt: jittered}});
assert.ok(live()[live().length - 1].delay >= 5000 && live()[live().length - 1].delay < 6000);
fire(live()[live().length - 1]);
randomValue = 0.5;

// Server errors retry; other client errors and non-poll elements do not.
const before = timers.length;
listeners['htmx:responseError']({detail: {elt: poller(), xhr: response(404, null)}});
listeners['htmx:responseError']({detail: {elt: plain, xhr: response(429, null)}});
assert.strictEqual(timers.length, before);
const server = poller();
listeners['htmx:responseError']({detail: {elt: server, xhr: response(503, null)}});
assert.strictEqual(timers.length, before + 1);

// Removal clears the timer; a timer that still fires on a detached element does nothing.
listeners['htmx:beforeCleanupElement']({detail: {elt: server}});
assert.strictEqual(timers[timers.length - 1].live, false);
assert.ok(cleared.includes(timers.length));
const detached = poller();
listeners['htmx:responseError']({detail: {elt: detached, xhr: response(429, '3')}});
detached.isConnected = false;
const count = triggered.length;
fire(live()[live().length - 1]);
assert.strictEqual(triggered.length, count);
assert.strictEqual(live().length, 0);
"""


def test_t10_polling_resumes_once_after_a_refused_poll():
    node = shutil.which("node")
    assert node is not None, "Node.js is required for the polling contract test"
    subprocess.run(  # noqa: S603 - fixed harness and repository-owned script
        [node, "-e", _POLL_HARNESS, str(ROOT / "static" / "lab-poll.js")],
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    )


def test_pollers_are_marked_and_the_script_is_loaded_without_inline_code():
    for template in ("_status.html", "_operation.html"):
        source = (ROOT / "templates" / "labs" / template).read_text()
        assert "data-lab-poll" in source and 'hx-trigger="load delay:2s, lab-poll-retry"' in source
    detail = (ROOT / "templates" / "labs" / "detail.html").read_text()
    assert '<script src="/static/lab-poll.js' in detail and "<script>" not in detail
