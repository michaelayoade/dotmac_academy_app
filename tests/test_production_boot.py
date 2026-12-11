"""Production-mode boot guard for the kernel a111 pin.

CI runs with ``ENVIRONMENT=dev``, where a missing ``surface_selection`` is only a
warning; kernel a111 turns it into a fatal ``ValueError`` in production. These
tests build the assembly in a subprocess with a production-valid environment
(documentation-range hosts, throw-away secrets, unreachable database; no
connection is opened because the app is only constructed, never started) and
compare the effective route table (``app.routes``, including the websocket and
static mounts) with the snapshot captured from the deployed 236feae0 / a109 app.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = ROOT / "tests" / "fixtures" / "route_snapshot_236feae0.json"

PROD_ENV = {
    "ENVIRONMENT": "production",
    "TENANCY": "single",
    "RATE_LIMIT_ENABLED": "true",
    "CSRF_ENABLED": "true",
    "DATABASE_URL": "postgresql+psycopg://app_user@192.0.2.1:1/academy",
    "PLATFORM_DATABASE_URL": "postgresql+psycopg://platform_api@192.0.2.1:1/academy",
    "TRUSTED_HOSTS": "academy.example.test",
    "PLATFORM_ROOT_DOMAIN": "academy.example.test",
    "JWT_SECRET": "jwt-test-secret-0123456789abcdef0123456789abcdef",
    "SESSION_HASH_SECRET": "session-test-secret-0123456789abcdef012345",
    "CSRF_SECRET": "csrf-test-secret-0123456789abcdef0123456789ab",
}

ROUTES = """
import json

from app.main import app


def rows(routes):
    # FastAPI 0.140 nests endpoints inside _IncludedRouter rows with an empty path: walk the effective routes.
    for r in routes:
        if hasattr(r, "effective_route_contexts"):
            for c in r.effective_route_contexts():
                yield [type(c.original_route).__name__, c.path or getattr(c.original_route, "path", ""),
                       sorted(c.methods or []), c.name or ""]
        else:
            yield [type(r).__name__, getattr(r, "path", ""), sorted(getattr(r, "methods", None) or []), getattr(r, "name", "") or ""]


out = sorted(rows(app.routes), key=lambda x: (x[1], x[0], x[2], x[3]))
print("ROUTES-JSON" + json.dumps(out))
"""

NO_SELECTION = """
import dataclasses

from app.assembly import assembly
from app.kernel_runtime import create_academy_app

try:
    create_academy_app(dataclasses.replace(assembly, surface_selection=None))
except ValueError as exc:
    assert "surface_selection" in str(exc), type(exc).__name__
    print("REFUSED-OK")
else:
    raise SystemExit("production boot without surface_selection was not refused")
"""


def _run(code: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k not in PROD_ENV}
    env.update(PROD_ENV)
    return subprocess.run(  # noqa: S603 - fixed interpreter + constant script
        [sys.executable, "-c", code],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )


def test_production_mode_boots_and_route_table_equals_deployed_snapshot():
    result = _run(ROUTES)
    assert result.returncode == 0, result.stderr[-2000:]
    line = next(ln for ln in result.stdout.splitlines() if ln.startswith("ROUTES-JSON"))
    got = json.loads(line[len("ROUTES-JSON") :])
    want = json.loads(SNAPSHOT.read_text())
    # The snapshot must hold real (method, path) endpoints, never only router wrappers (it once did).
    assert len(want) >= 150 and sum(1 for r in want if r[0] == "APIRoute" and r[1] and r[2]) >= 150
    assert any(r[2] == ["POST"] and r[1] == "/auth/login" for r in want)
    assert any(r[0] == "APIWebSocketRoute" for r in want) and any(r[0] == "Mount" and r[1] == "/static" for r in want)
    assert got == want


def test_production_boot_refuses_a_missing_surface_selection():
    result = _run(NO_SELECTION)
    assert result.returncode == 0, result.stdout[-1000:] + result.stderr[-2000:]
    assert "REFUSED-OK" in result.stdout
