"""Autosave under the live ``lock_timeout``: 55P03 is a 204, anything else still raises."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from sqlalchemy.exc import OperationalError

from app.services import entrance_exam
from app.web import apply as apply_web


def _call(monkeypatch, error):
    tenant = SimpleNamespace(id=uuid4())
    applicant = SimpleNamespace(assessment_taken_at=None, assessment_deadline=None)
    monkeypatch.setattr(apply_web, "require_tenant", lambda request: tenant)
    monkeypatch.setattr(entrance_exam, "applicant_for_token", lambda *a, **k: applicant)
    monkeypatch.setattr(apply_web, "_exam_questions", lambda *a, **k: [])

    def boom(*a, **k):
        raise error

    monkeypatch.setattr(entrance_exam, "autosave_answers", boom)
    db = MagicMock()
    form = SimpleNamespace(get=lambda key, default=None: "tok", getlist=lambda key: [])
    return db, lambda: apply_web.assessment_autosave(SimpleNamespace(), form, db)


def _operational_error(sqlstate):
    orig = SimpleNamespace(sqlstate=sqlstate, pgcode=sqlstate)
    return OperationalError("UPDATE applicants", {}, orig)  # type: ignore[arg-type]


def test_lock_not_available_returns_204_rolls_back_and_logs(monkeypatch):
    db, call = _call(monkeypatch, _operational_error("55P03"))
    log = MagicMock()
    # The app's logging setup may detach handlers, so assert on the logger call itself.
    monkeypatch.setattr(apply_web, "logger", log)
    response = call()
    assert response.status_code == 204
    db.rollback.assert_called_once()
    assert "lock_not_available" in log.warning.call_args.args[0]


def test_other_operational_errors_still_raise(monkeypatch):
    db, call = _call(monkeypatch, _operational_error("57014"))
    with pytest.raises(OperationalError):
        call()
    db.rollback.assert_not_called()
