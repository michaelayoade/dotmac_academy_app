"""Autosave must never self-deadlock a worker (Academy RCA, 2026-12-10).

Regression for the WORKER TIMEOUT storm: ``assessment_autosave`` was ``async def``
running a sync Session ``SELECT ... FOR UPDATE`` on the event loop, with its commit
deferred to a threadpool teardown. Overlapping saves for one applicant then blocked
the loop on a lock only that loop could release.

Runs the genuine assembly (tenant resolution, CSRF, transactions) in a fresh
process bound to the per-test genesis database, like tests/test_http_journeys.py.
Overlapping requests share ONE event loop (httpx ASGITransport), which is the
production topology of a single uvicorn worker; a watchdog turns a deadlock into
a failure instead of a hang.
"""

from __future__ import annotations

from uuid import uuid4

from dotmac_learning.participation_models import Cohort, CohortTrack, Track

from tests.issue2_wave2_support import _bank_with_questions
from tests.issue2_wave3_support import current_account

# The journey runner and its fresh-process bootstrap are shared, not copied.
from tests.test_http_journeys import _run

assert current_account  # Imported pytest fixture.

_JOURNEY = r"""
import asyncio
import threading
import time

import httpx

from app.services import entrance_exam

def start_sitting(email):
    csrf_get("/apply")
    submitted = post("/apply", {
        "first_name": "Auto", "last_name": "Save", "email": email,
        "track_choice": os.environ["JOURNEY_CHOICE"], "has_device": "yes",
    })
    assert submitted.status_code == 200 and "Application received" in submitted.text
    exam = emailed_link("entrance_invite", "/apply/assessment", email)
    token = parse_qs(urlsplit(exam).query)["token"][0]
    csrf_get(exam)
    assert post("/apply/assessment/start", {"token": token}).status_code == 303
    return token

def saved(email):
    return rows(Applicant, email=email)[0]

def on_one_loop(coro_factory, timeout):
    # A deadlocked loop cannot cancel itself: run it in a thread and join with a limit.
    out = {}
    def runner():
        try:
            out["result"] = asyncio.run(coro_factory())
        except BaseException as exc:
            out["error"] = exc
    t = threading.Thread(target=runner, daemon=True)
    started = time.monotonic()
    t.start()
    t.join(timeout)
    assert not t.is_alive(), f"event loop deadlocked: no completion within {timeout}s"
    if "error" in out:
        raise out["error"]
    return out["result"], time.monotonic() - started

csrf = None

def async_client():
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url=origin,
        cookies={"csrf_token": csrf},
        headers={"x-csrf-token": csrf, "Origin": origin},
    )

# ---- 1. overlapping autosaves for ONE applicant on ONE loop: no deadlock, last write wins
email = "storm@example.test"
token = start_sitting(email)
csrf = client.cookies.get("csrf_token")
assert csrf

async def storm():
    async with async_client() as c:
        first = await asyncio.wait_for(asyncio.gather(
            *[c.post("/apply/assessment/save", data={"token": token, "q1": "A", "q2": "B"}) for _ in range(8)],
            c.post("/apply/assessment/save", data={"token": token, "q1": "C"}),
        ), timeout=20)
        last = await asyncio.wait_for(
            c.post("/apply/assessment/save", data={"token": token, "q1": "D", "q2": "B"}), timeout=20)
        return first, last

(first, last), elapsed = on_one_loop(storm, timeout=45)
assert [r.status_code for r in first] == [204] * 9, [r.status_code for r in first]
assert last.status_code == 204
assert elapsed < 20, elapsed
assert saved(email).assessment_answers == {"q1": ["D"], "q2": ["B"]}

# ---- 2. submit after autosave: autosaved answers survive; late saves cannot touch the graded sitting
email2 = "submit@example.test"
token2 = start_sitting(email2)

async def autosave_then_flag():
    async with async_client() as c:
        r = await asyncio.wait_for(
            c.post("/apply/assessment/save", data={"token": token2, "q1": "A", "q2": "A"}), timeout=20)
        return r

r, _ = on_one_loop(autosave_then_flag, timeout=45)
assert r.status_code == 204
assert saved(email2).assessment_answers == {"q1": ["A"], "q2": ["A"]}
# Submit carries only q3/q4: the autosaved q1/q2 must still be graded (score 1.0 needs all four).
graded = post("/apply/assessment", {"token": token2, "q3": "A", "q4": "A"})
assert graded.status_code == 200 and "Assessment submitted" in graded.text, graded.text[:300]
row = saved(email2)
assert row.assessment_taken_at is not None and row.assessment_score == 1.0
final_answers = dict(row.assessment_answers or {})
late = post("/apply/assessment/save", {"token": token2, "q1": "C", "q2": "C", "q3": "C", "q4": "C"})
assert late.status_code == 204
assert dict(saved(email2).assessment_answers or {}) == final_answers
assert saved(email2).assessment_score == 1.0

# ---- 3. concurrent autosave + submit on one loop both complete
email3 = "race@example.test"
token3 = start_sitting(email3)

async def save_and_submit():
    async with async_client() as c:
        return await asyncio.wait_for(asyncio.gather(
            c.post("/apply/assessment/save", data={"token": token3, "q1": "A"}),
            c.post("/apply/assessment", data={"token": token3, "q1": "A", "q2": "A", "q3": "A", "q4": "A"}),
            c.post("/apply/assessment/save", data={"token": token3, "q2": "B"}),
        ), timeout=30)

results, _ = on_one_loop(save_and_submit, timeout=60)
assert results[0].status_code == 204 and results[2].status_code == 204
assert results[1].status_code == 200 and "Assessment submitted" in results[1].text
row = saved(email3)
assert row.assessment_taken_at is not None and row.assessment_score == 1.0

# ---- 4. the guarded UPDATE itself: waits for the holder's commit, then the later write wins
email4 = "guard@example.test"
token4 = start_sitting(email4)
tenant_sql = text("SELECT set_config('app.current_tenant', :tenant, true)")
with Session(engine) as one, Session(engine) as two:
    one.execute(tenant_sql, {"tenant": str(tid)})
    two.execute(tenant_sql, {"tenant": str(tid)})
    assert entrance_exam.autosave_answers(one, tenant_id=tid, raw=token4, answers={"q1": ["A"]})
    done = {}
    def second():
        done["ok"] = entrance_exam.autosave_answers(two, tenant_id=tid, raw=token4, answers={"q1": ["B"]})
        two.commit()
    t = threading.Thread(target=second, daemon=True)
    t.start()
    time.sleep(0.5)
    one.commit()
    t.join(15)
    assert not t.is_alive() and done["ok"] is True
assert saved(email4).assessment_answers == {"q1": ["B"]}
"""


def test_overlapping_autosaves_submit_after_autosave_and_guarded_update(current_account):
    a = current_account
    bank = _bank_with_questions(a.admin, a.tenant)
    cohort = Cohort(tenant_id=a.tid, name="Autosave", discipline="fiber", status="active", entrance_bank_id=bank.id)
    track = Track(tenant_id=a.tid, slug=uuid4().hex, name="Autosave track", status="active")
    a.admin.add_all([cohort, track])
    a.admin.flush()
    a.admin.add(CohortTrack(tenant_id=a.tid, cohort_id=cohort.id, track_id=track.id, status="active"))
    a.admin.commit()
    _run(a, _JOURNEY, JOURNEY_CHOICE=f"{cohort.id}:{track.id}")
