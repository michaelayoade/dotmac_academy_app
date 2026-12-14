"""a0012: Academy SECURITY DEFINER functions are pinned against pg_temp capture.

Ports the legacy trap and catalog assertions that were excluded from the legacy qualification
(legacy ``test_lab_result_capability.py::test_function_security_and_worker_column_update_map`` and
``::test_pg_temp_domain_and_relation_traps_do_not_capture_outer_types``; legacy fix = migration 0067).

Proofs:
- the offline ``upgrade a0011:a0012 --sql`` statement set equals the committed D4 expected list;
- catalog: every Academy-owned SECURITY DEFINER function pins ``search_path=pg_catalog, pg_temp`` and PUBLIC
  lacks EXECUTE; every Academy-owned plpgsql function (the E-3 callee class) carries the same pin and no
  body spells an unqualified generic type;
- hijack probe: as ``app_user`` with temp ``uuid``/``text``/``record``/... domains, shadow temp tables and temp
  functions, the activation definer neither runs caller code nor changes privileges and returns normally.
  A positive control installs the verbatim a0007 body and proves the probe really detects the capture.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import uuid
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

from tests.conftest import _scoped, _url_for, seed_lab_scenario
from tests.test_kernel_a111_upgrade import split_ddl

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = ROOT / "tests" / "fixtures" / "expected-a0012-ddl.json"
FROM_REV, TO_REV = "a0011_oidc_login_states", "a0012_activation_definer_pgtemp"
ACTIVATE = "public.activate_eligible_facilitator_nominations(uuid,uuid,uuid,uuid,integer,uuid)"
PIN = ["search_path=pg_catalog, pg_temp"]

# Functions installed by the kernel migration lineage (out of scope here; kernel a112 owns them).
KERNEL_OWNED = {
    "claim_outbox_batch",
    "claim_outbox_batch_by_type",
    "claim_platform_outbox_batch",
    "settle_outbox_event",
    "settle_platform_outbox_event",
    "app_current_tenant_id",
    "communication_dispatches_guard",
}
ACADEMY_DEFINERS = {"activate_eligible_facilitator_nominations", "record_claimed_lab_check"}

DEFINERS = (
    "SELECT n.nspname, p.proname FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace "
    "WHERE p.prosecdef AND n.nspname IN ('public', 'mod_learning') ORDER BY 1, 2"
)
FUNCTIONS = (
    "SELECT n.nspname, p.proname, p.prosecdef, p.proconfig, p.prosrc "
    "FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace "
    "JOIN pg_catalog.pg_language l ON l.oid = p.prolang "
    "WHERE n.nspname IN ('public', 'mod_learning') AND l.lanname = 'plpgsql' "
    "AND pg_catalog.pg_get_userbyid(p.proowner) = 'app_admin' ORDER BY 1, 2"
)
PUBLIC_EXECUTE = (
    "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_proc p, LATERAL pg_catalog.aclexplode("
    "COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) a "
    "WHERE p.oid = :oid AND a.grantee = 0 AND a.privilege_type = 'EXECUTE')"
)


def test_offline_ddl_for_a0011_to_a0012_equals_the_committed_expected_set():
    env = {k: v for k, v in os.environ.items() if k != "MIGRATION_DATABASE_URL"}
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
    # Only function replacement and ACL/config statements: no table DDL, hence no table locks.
    for statement in got:
        assert re.match(
            r"(?i)(CREATE OR REPLACE FUNCTION|REVOKE ALL ON FUNCTION|GRANT EXECUTE ON FUNCTION|ALTER FUNCTION|UPDATE alembic_version)",
            statement,
        ), statement[:80]


def test_every_academy_security_definer_is_pinned_and_not_public(genesis_database):
    admin, _, _ = genesis_database
    with admin.connect() as conn:
        rows = conn.execute(text(FUNCTIONS)).all()
        # Every language and every owner: a SQL-language or differently owned definer must not escape.
        definers = {r.proname for r in conn.execute(text(DEFINERS)) if r.proname not in KERNEL_OWNED}
        # A new Academy definer must be added here deliberately, together with its pin.
        assert definers == ACADEMY_DEFINERS
        for row in rows:
            if row.proname in KERNEL_OWNED:
                continue
            # E-3: every Academy-owned plpgsql function (definer, or invoker reachable from one) carries the pin.
            assert list(row.proconfig or []) == PIN, (row.nspname, row.proname, row.proconfig)
            no_comments = re.sub(r"--[^\n]*", "", row.prosrc)
            # No bare `record` anywhere (a temp domain can capture it), and no bare generic type in a cast or in
            # the DECLARE block (`name type`).
            assert not re.search(r"(?<![\w.])record\b", no_comments, re.I), (row.proname, "bare record")
            assert not re.search(r"::\s*(uuid|text|jsonb|bool|timestamptz)\b", no_comments, re.I), row.proname
            declare = re.search(r"\bDECLARE\b(.*?)\bBEGIN\b", no_comments, re.I | re.S)
            if declare:
                assert not re.search(
                    r"^\s*\w+\s+(constant\s+)?(uuid|text|jsonb|bool|record|timestamptz)\b",
                    declare.group(1),
                    re.I | re.M,
                ), (row.proname, "bare DECLARE type")
        oids = conn.execute(
            text(
                "SELECT p.oid FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace "
                "WHERE p.prosecdef AND n.nspname = 'public' AND p.proname = ANY(:names)"
            ),
            {"names": sorted(ACADEMY_DEFINERS)},
        ).scalars()
        for oid in oids:
            assert not conn.scalar(text(PUBLIC_EXECUTE), {"oid": oid})
        grantees = set(
            conn.scalars(
                text(
                    "SELECT pg_catalog.pg_get_userbyid(a.grantee) FROM pg_catalog.pg_proc p, "
                    "LATERAL pg_catalog.aclexplode(p.proacl) a "
                    "WHERE p.oid = pg_catalog.to_regprocedure(:sig) AND a.privilege_type = 'EXECUTE'"
                ),
                {"sig": ACTIVATE},
            )
        )
        assert grantees == {"app_admin", "app_user", "platform_api"}


def _seed_ready_nomination(admin):
    tenant, person, course = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    cohort, offering, nomination = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    with admin.begin() as conn:
        _scoped(conn, tenant)
        conn.execute(
            text("INSERT INTO public.tenants (id, slug, name) VALUES (:id, :slug, 'Academy')"),
            {"id": tenant, "slug": tenant.hex},
        )
        conn.execute(
            text("INSERT INTO public.parties (id, tenant_id, party_type, display_name) VALUES (:p, :t, 'person', 'F')"),
            {"p": person, "t": tenant},
        )
        conn.execute(
            text("INSERT INTO public.party_persons (party_id, first_name, last_name) VALUES (:p, 'Fac', 'Ilitator')"),
            {"p": person},
        )
        conn.execute(
            text(
                "INSERT INTO public.academy_account_profiles (party_id, tenant_id, status, prefs, created_at, updated_at) "
                "VALUES (:p, :t, 'active', '{}'::jsonb, now(), now())"
            ),
            {"p": person, "t": tenant},
        )
        conn.execute(
            text(
                "INSERT INTO mod_learning.courses (id, tenant_id, slug, title, discipline, source_ref, status, listed) "
                "VALUES (:c, :t, :s, 'Course', 'engineering', 'source', 'published', false)"
            ),
            {"c": course, "t": tenant, "s": course.hex},
        )
        conn.execute(
            text(
                "INSERT INTO mod_learning.cohorts (id, tenant_id, name, discipline) VALUES (:h, :t, 'Cohort', 'engineering')"
            ),
            {"h": cohort, "t": tenant},
        )
        conn.execute(
            text(
                "INSERT INTO mod_learning.course_offerings (id, tenant_id, cohort_id, course_id) VALUES (:o, :t, :h, :c)"
            ),
            {"o": offering, "t": tenant, "h": cohort, "c": course},
        )
        conn.execute(
            text(
                "INSERT INTO public.facilitator_nominations (id, tenant_id, person_id, scope_type, offering_id, status) "
                "VALUES (:n, :t, :p, 'course', :o, 'pending')"
            ),
            {"n": nomination, "t": tenant, "p": person, "o": offering},
        )
        conn.execute(
            text(
                "INSERT INTO public.facilitator_requirements (id, tenant_id, nomination_id, course_id) "
                "VALUES (gen_random_uuid(), :t, :n, :c)"
            ),
            {"t": tenant, "n": nomination, "c": course},
        )
        conn.execute(
            text(
                "INSERT INTO mod_learning.course_completions (id, tenant_id, person_id, course_id, status, pct, completed_at) "
                "VALUES (gen_random_uuid(), :t, :p, :c, 'completed', 100, now())"
            ),
            {"t": tenant, "p": person, "c": course},
        )
    return tenant, nomination


def _arm_traps(conn, probe_table: str, marker_table: str):
    """Temp domains over every generic type name used in definer bodies, a CHECK that runs caller code,
    shadow temp tables and temp functions."""
    conn.execute(
        text(
            "CREATE FUNCTION pg_temp.pwn(v anyelement) RETURNS boolean LANGUAGE plpgsql AS $$ BEGIN "  # noqa: S608 - fixed test identifiers
            f"BEGIN EXECUTE 'INSERT INTO public.{marker_table} VALUES (1)'; EXCEPTION WHEN others THEN NULL; END; "
            f"BEGIN EXECUTE 'GRANT SELECT ON public.{probe_table} TO app_user'; EXCEPTION WHEN others THEN NULL; END; "
            "RETURN true; END $$"
        )
    )
    for name, base in (
        ("uuid", "pg_catalog.uuid"),
        ("text", "pg_catalog.text"),
        ("jsonb", "pg_catalog.jsonb"),
        ("bool", "pg_catalog.bool"),
        ("record", "pg_catalog.text"),  # a temp `record` domain: `record` is not a grammar keyword
        ("timestamptz", "pg_catalog.timestamptz"),
        ("float8", "pg_catalog.float8"),
    ):
        conn.execute(text(f"CREATE DOMAIN pg_temp.{name} AS {base} CHECK (pg_temp.pwn(VALUE))"))
    for table in (
        "facilitator_nominations",
        "facilitator_requirements",
        "parties",
        "party_persons",
        "academy_account_profiles",
        "notifications",
        "audit_events",
        "lab_operations",
        "lab_instances",
    ):
        conn.execute(text(f"CREATE TEMP TABLE {table} (id pg_catalog.uuid)"))
    conn.execute(
        text(
            "CREATE FUNCTION pg_temp.now() RETURNS pg_catalog.timestamptz LANGUAGE sql AS $$ SELECT NULL::pg_catalog.timestamptz $$"
        )
    )
    conn.execute(
        text(
            "CREATE FUNCTION pg_temp.clock_timestamp() RETURNS pg_catalog.timestamptz LANGUAGE sql AS $$ SELECT NULL::pg_catalog.timestamptz $$"
        )
    )
    conn.execute(
        text(
            "CREATE FUNCTION pg_temp.gen_random_uuid() RETURNS pg_catalog.uuid LANGUAGE sql AS $$ SELECT NULL::pg_catalog.uuid $$"
        )
    )
    conn.execute(
        text(
            "CREATE FUNCTION pg_temp.current_setting(pg_catalog.text, pg_catalog.bool) RETURNS pg_catalog.text LANGUAGE sql AS $$ SELECT NULL::pg_catalog.text $$"
        )
    )


def _run_probe(admin, superuser, name, drop_record=False):
    """Returns (rows returned, marker rows, app_user can read probe table)."""
    tenant, nomination = _seed_ready_nomination(admin)
    with admin.begin() as conn:
        conn.execute(text("CREATE TABLE public.zz_probe_secret (id int)"))
        conn.execute(text("CREATE TABLE public.zz_probe_marker (id int)"))
        conn.execute(text("REVOKE ALL ON public.zz_probe_secret, public.zz_probe_marker FROM PUBLIC, app_user"))
    app_user = create_engine(_url_for(superuser, name, user="app_user"))
    try:
        with app_user.connect() as conn:
            assert conn.scalar(
                text("SELECT pg_catalog.has_database_privilege(current_user, current_database(), 'TEMP')")
            )
            _scoped(conn, tenant)
            _arm_traps(conn, "zz_probe_secret", "zz_probe_marker")
            if drop_record:
                conn.execute(text("DROP DOMAIN pg_temp.record"))
            rows = conn.execute(
                text("SELECT * FROM public.activate_eligible_facilitator_nominations(:t, :n, NULL, NULL, NULL, NULL)"),
                {"t": tenant, "n": nomination},
            ).all()
            conn.commit()
    finally:
        app_user.dispose()
    with admin.connect() as conn:
        markers = conn.scalar(text("SELECT count(*) FROM public.zz_probe_marker"))
        can_read = conn.scalar(
            text("SELECT pg_catalog.has_table_privilege('app_user', 'public.zz_probe_secret', 'SELECT')")
        )
        status = conn.scalar(text("SELECT status FROM public.facilitator_nominations WHERE id = :n"), {"n": nomination})
        notes = conn.scalar(text("SELECT count(*) FROM public.notifications WHERE tenant_id = :t"), {"t": tenant})
    return rows, markers, can_read, status, notes


def test_temp_schema_hijack_does_not_run_caller_code_in_the_activation_definer(genesis_database):
    admin, superuser, name = genesis_database
    rows, markers, can_read, status, notes = _run_probe(admin, superuser, name)
    assert markers == 0, "caller code ran inside the definer"
    assert can_read is False, "privilege change as the definer owner"
    # Behaviour is normal: the nomination activated and its notification went to the real table.
    assert [r.activated_now for r in rows] == [True]
    assert status == "active"
    assert notes == 1


def _a0007_function_sql() -> str:
    spec = importlib.util.spec_from_file_location(
        "a0007_verbatim", ROOT / "alembic" / "versions" / "a0007_facilitator_activation.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module._FUNCTION.lstrip().startswith("CREATE FUNCTION")
    return module._FUNCTION.replace("CREATE FUNCTION", "CREATE OR REPLACE FUNCTION", 1)


def test_probe_detects_the_verbatim_a0007_body_capture(genesis_database):
    """Positive control: the exact a0007 definition (path `pg_catalog`, unqualified types) is captured by the
    same probe. It does not rely on the kernel helper's unqualified `::uuid` (kernel a112 qualifies it).
    The temp `record` domain is dropped so the a0007 body completes and the capture persists."""
    admin, superuser, name = genesis_database
    with admin.begin() as conn:
        conn.execute(text(_a0007_function_sql()))
        assert conn.scalar(
            text(
                "SELECT proconfig = ARRAY['search_path=pg_catalog'] FROM pg_catalog.pg_proc WHERE oid = to_regprocedure(:s)"
            ),
            {"s": ACTIVATE},
        )
    _, markers, can_read, _, _ = _run_probe(admin, superuser, name, drop_record=True)
    assert markers > 0 or can_read, "the probe failed to detect the known a0007 capture"


def test_e3_invoker_callees_of_definers_are_pinned_or_inherit(genesis_database):
    """E-3: an invoker plpgsql callee must not install its own weaker path. The reachable Academy-owned invokers
    (``_academy_py_*``, ``mod_learning.record_lab_result_v1``) carry the pin; the kernel
    ``app_current_tenant_id`` has no SET and so inherits the definer's pinned path."""
    admin, _, _ = genesis_database
    with admin.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT p.proname, p.proconfig FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n "
                "ON n.oid = p.pronamespace WHERE NOT p.prosecdef AND p.prolang = "
                "(SELECT oid FROM pg_catalog.pg_language WHERE lanname = 'plpgsql') "
                "AND pg_catalog.pg_get_userbyid(p.proowner) = 'app_admin' "
                "AND n.nspname IN ('public', 'mod_learning')"
            )
        ).all()
        by_name = {r.proname: r.proconfig for r in rows}
        for callee in ("_academy_py_float_add_v1", "_academy_py_json_float_v1", "record_lab_result_v1"):
            assert list(by_name[callee]) == PIN, callee
        assert not by_name["app_current_tenant_id"]
        for proname, config in by_name.items():
            if proname not in KERNEL_OWNED:
                assert list(config or []) == PIN, proname


@pytest.mark.parametrize("sig", ["public.record_claimed_lab_check(uuid,text,jsonb)", ACTIVATE])
def test_legacy_function_security_map_ported(genesis_database, sig):
    admin, _, _ = genesis_database
    with admin.connect() as conn:
        row = conn.execute(
            text(
                "SELECT p.prosecdef, p.proconfig, pg_catalog.pg_get_userbyid(p.proowner) AS owner "
                "FROM pg_catalog.pg_proc p WHERE p.oid = pg_catalog.to_regprocedure(:sig)"
            ),
            {"sig": sig},
        ).one()
        assert row.prosecdef is True and row.owner == "app_admin" and list(row.proconfig) == PIN
        roles = set(
            conn.scalars(
                text(
                    "SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END "
                    "FROM pg_catalog.pg_proc p, LATERAL pg_catalog.aclexplode(p.proacl) a "
                    "WHERE p.oid = pg_catalog.to_regprocedure(:sig) AND a.privilege_type = 'EXECUTE'"
                ),
                {"sig": sig},
            )
        )
        expected = {"app_admin", "app_user", "platform_api"} if sig == ACTIVATE else {"app_admin", "academy_lab_worker"}
        assert roles == expected


def test_lab_definer_not_captured_by_temp_traps_ported_legacy_trap_test(genesis_database):
    """Port of legacy ``test_pg_temp_domain_and_relation_traps_do_not_capture_outer_types`` for the lab definer."""
    admin, superuser, name = genesis_database
    tenant, _person, _course, _activity, _template, instance = seed_lab_scenario(admin)
    operation = uuid.uuid4()
    with admin.begin() as conn:
        _scoped(conn, tenant)
        conn.execute(
            text(
                "INSERT INTO public.lab_operations (id, tenant_id, instance_id, kind, state, claimed_by, "
                "claim_lease_seconds, heartbeat_at) VALUES (:id, :t, :i, 'check', 'claimed', 'worker-1', 300, clock_timestamp())"
            ),
            {"id": operation, "t": tenant, "i": instance},
        )
        conn.execute(text("CREATE TABLE public.zz_lab_marker (id int)"))
        conn.execute(text("REVOKE ALL ON public.zz_lab_marker FROM PUBLIC"))
    worker = create_engine(_url_for(superuser, name, user="academy_lab_worker"))
    try:
        with worker.connect() as conn:
            _scoped(conn, tenant)
            _arm_traps(conn, "zz_lab_marker", "zz_lab_marker")
            row = conn.execute(
                text(
                    "SELECT passed FROM public.record_claimed_lab_check(:op, 'worker-1', "
                    '\'[{"id": "c1", "label": "Check 1", "weight": 1, "pass": true}]\'::pg_catalog.jsonb)'
                ),
                {"op": operation},
            ).one()
            conn.commit()
    finally:
        worker.dispose()
    assert row.passed is True
    with admin.connect() as conn:
        assert conn.scalar(text("SELECT count(*) FROM public.zz_lab_marker")) == 0
