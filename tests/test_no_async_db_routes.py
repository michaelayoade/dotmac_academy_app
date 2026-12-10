"""No ``async def`` route (or async dependency) may depend on ``get_db``.

``get_db`` yields a *sync* SQLAlchemy Session. Used from ``async def`` code it
runs blocking psycopg calls ON THE EVENT LOOP, and the commit happens later in the
sync generator's teardown (threadpool). Two requests for the same row then
self-deadlock the worker: the second blocks the loop in ``SELECT ... FOR UPDATE``
waiting for the first's lock, whose commit can only be scheduled by that same
loop. Result: gunicorn WORKER TIMEOUT and a lost write (Academy, 2026-12-10).

Rule: anything that touches ``get_db`` is a plain ``def`` so FastAPI runs it in the
threadpool. If an async step is needed (reading the body, proxying), put it in a
DB-free async dependency, or let a sync dependency do the DB work and have the
async handler consume its result.
"""

from __future__ import annotations

import inspect

from fastapi.dependencies.models import Dependant
from fastapi.routing import APIRoute, APIWebSocketRoute

from app.api.deps import get_db, get_platform_db
from app.main import app

_SYNC_SESSIONS = (get_db, get_platform_db)


def _routes(routes):
    for route in routes:
        if isinstance(route, (APIRoute, APIWebSocketRoute)):
            yield route
            continue
        original_router = getattr(route, "original_router", None)
        if original_router is not None:
            yield from _routes(original_router.routes)


def _is_async(call) -> bool:
    return inspect.iscoroutinefunction(call) or inspect.isasyncgenfunction(call)


def _violations(dependant: Dependant, where: str, seen: set[int]) -> list[str]:
    found: list[str] = []
    if id(dependant) in seen:
        return found
    seen.add(id(dependant))
    call = dependant.call
    if call is not None and _is_async(call) and any(sub.call in _SYNC_SESSIONS for sub in dependant.dependencies):
        found.append(f"{where}: async {getattr(call, '__qualname__', call)} depends on a sync Session dependency")
    for sub in dependant.dependencies:
        found.extend(_violations(sub, where, seen))
    return found


def test_no_async_callable_depends_on_get_db():
    found: list[str] = []
    for route in _routes(app.routes):
        methods = ",".join(sorted(getattr(route, "methods", None) or ["WS"]))
        found.extend(_violations(route.dependant, f"{methods} {route.path}", set()))
    assert found == [], "async code must not use the sync get_db Session:\n" + "\n".join(sorted(set(found)))


def test_guard_detects_an_async_route_using_get_db():
    """The guard itself must be able to fail."""
    from fastapi import APIRouter, Depends, FastAPI

    probe_app = FastAPI()
    router = APIRouter()

    @router.post("/probe")
    async def bad(db=Depends(get_db)):  # pragma: no cover - never called
        return None

    probe_app.include_router(router)
    found: list[str] = []
    for route in _routes(probe_app.routes):
        found.extend(_violations(route.dependant, route.path, set()))
    assert found and "bad" in found[0]
