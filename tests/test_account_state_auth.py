"""Account-state authentication proof: inactive and suspended accounts are refused.

Part of the kernel a111 hardening (plan sha 5c424a53). These tests pass on
the a109 pin: Academy's own login and per-request guards already refuse a
deactivated (``Party.is_active`` false) or suspended (profile status) account,
and an existing live session is refused on its next request without any
revoke. They then keep passing after the kernel bump (defence in depth).
"""

from __future__ import annotations

import pytest
from dotmac_kernel.deps import authenticate_request, authorize_party
from dotmac_kernel.models import AuthSession, Party
from dotmac_kernel.session_runtime import resolve_database_runtime
from sqlalchemy import func, select, update

from app.api import auth as api_auth
from app.models.identity_extensions import AcademyAccountProfile
from app.services import ical, web_auth
from app.web import calendar_feed as calendar_feed_web
from app.web import reports as reports_web
from tests.issue2_wave3_support import current_account, grant_std, make_client, make_request, tenant_b

assert current_account and tenant_b

PASSWORD = "chosen-password9"


def _set_state(a, state: str, *, on: bool) -> None:
    if state == "inactive":
        a.admin.execute(update(Party).where(Party.id == a.pid).values(is_active=not on))
    else:
        a.admin.execute(
            update(AcademyAccountProfile)
            .where(AcademyAccountProfile.party_id == a.pid)
            .values(status="suspended" if on else "active")
        )
    a.admin.commit()


def _sessions(a) -> int:
    a.admin.rollback()
    return a.admin.scalar(select(func.count()).select_from(AuthSession).where(AuthSession.party_id == a.pid))


def _rescope(a) -> None:
    a.db.rollback()
    resolve_database_runtime().set_tenant(a.db, a.tid)


def _client(a):
    return make_client(a, api_auth.router, reports_web.router)


def _bearer(a):
    return {"Authorization": f"Bearer {a.token}"}


@pytest.mark.parametrize("state", ["inactive", "suspended"])
def test_login_refused_for_correct_password_like_wrong_password_and_no_session(current_account, state):
    a = current_account
    _set_state(a, state, on=True)
    before = _sessions(a)
    client = _client(a)
    client.cookies.clear()
    correct = client.post("/auth/login", json={"email": a.email, "password": PASSWORD})
    wrong = client.post("/auth/login", json={"email": a.email, "password": "not-the-password"})
    assert correct.status_code == 401
    assert (wrong.status_code, wrong.json()) == (correct.status_code, correct.json())
    assert "access_token" not in correct.text
    # The web sign-in the form route calls refuses identically.
    _rescope(a)
    assert web_auth.sign_in(a.db, tenant_id=a.tid, email=a.email, password=PASSWORD) is None
    a.db.commit()
    _rescope(a)
    assert _sessions(a) == before


@pytest.mark.parametrize("state", ["inactive", "suspended"])
def test_live_sessions_refused_on_next_request_and_reactivation_restores(current_account, state):
    a = current_account
    client = _client(a)
    assert client.get("/auth/me", headers=_bearer(a)).status_code == 200
    assert client.get("/instructor/reports").status_code != 303
    live_session = a.admin.scalar(select(AuthSession.revoked_at).where(AuthSession.id == a.session_id))
    assert live_session is None

    _set_state(a, state, on=True)  # no session revoke: only the account state flips
    assert a.admin.scalar(select(AuthSession.revoked_at).where(AuthSession.id == a.session_id)) is None
    assert client.get("/auth/me", headers=_bearer(a)).status_code == 401
    refused = client.get("/instructor/reports")
    assert refused.status_code == 303
    assert refused.headers["Location"] == "/login"

    _set_state(a, state, on=False)
    assert client.get("/auth/me", headers=_bearer(a)).status_code == 200
    assert client.get("/instructor/reports").status_code != 303
    _rescope(a)
    again = web_auth.sign_in(a.db, tenant_id=a.tid, email=a.email, password=PASSWORD)
    assert again is not None
    a.db.commit()


def test_kernel_seam_refuses_an_inactive_party_with_an_unrevoked_session(current_account):
    """Kernel a111 defence in depth: ``authenticate_request`` and ``authorize_party`` read ``Party.is_active`` per call."""
    import app.main  # noqa: F401  (create_app installs the declared-permission registry)

    a = current_account
    grant_std(a.admin, tenant_id=a.tid, party_id=a.pid, role="student")
    a.admin.commit()
    request = make_request(a.tenant, a.token)
    _rescope(a)
    party = authenticate_request(request, a.db, token=a.token)
    assert party is not None and party.id == a.pid
    assert authorize_party(a.db, tenant=a.tenant, party=party, code="academy.web.access") is True

    _set_state(a, "inactive", on=True)  # the session row stays unrevoked
    _rescope(a)
    assert authenticate_request(request, a.db, token=a.token) is None
    assert authorize_party(a.db, tenant=a.tenant, party=party, code="academy.web.access") is False

    _set_state(a, "inactive", on=False)
    _rescope(a)
    again = authenticate_request(request, a.db, token=a.token)
    assert again is not None and again.id == a.pid
    assert authorize_party(a.db, tenant=a.tenant, party=again, code="academy.web.access") is True


@pytest.mark.parametrize("state", ["inactive", "suspended"])
def test_calendar_feed_token_of_a_deactivated_or_suspended_account_is_a_404(current_account, state):
    a = current_account
    raw = ical.mint_feed_token(a.db, tenant_id=a.tid, person_id=a.pid)
    a.db.commit()
    client = make_client(a, calendar_feed_web.router)
    client.cookies.clear()
    ok = client.get("/calendar.ics", params={"token": raw})
    assert ok.status_code == 200 and ok.headers["content-type"].startswith("text/calendar")

    _set_state(a, state, on=True)
    refused = client.get("/calendar.ics", params={"token": raw})
    assert refused.status_code == 404 and "BEGIN:VCALENDAR" not in refused.text
    assert refused.json() == client.get("/calendar.ics", params={"token": "unknown"}).json()

    _set_state(a, state, on=False)
    assert client.get("/calendar.ics", params={"token": raw}).status_code == 200
