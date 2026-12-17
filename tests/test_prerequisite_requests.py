"""Exercise the real entitlement, roster and review transaction together."""

from uuid import uuid4

import pytest
from dotmac_learning.models import Course
from dotmac_learning.participation_models import Cohort, CourseOffering, CoursePrerequisite, Enrollment
from fastapi import HTTPException

from app.services import prerequisites
from app.services.entitlements import open_course_ids, unmet_prerequisites
from tests.issue2_wave3_support import current_account, grant_std, make_person_party, make_request

assert current_account


def test_request_reject_resubmit_approve_keeps_original_course_locked(current_account, monkeypatch):
    import dotmac_learning as learning
    from sqlalchemy import text
    from sqlalchemy.exc import OperationalError
    from sqlalchemy.orm import Session

    from app.services import admissions, notifications, roster
    from app.services.exceptions import BadRequestError
    from app.web import apply
    from tests.issue2_wave3_support import scope

    a = current_account
    grant_std(a.admin, tenant_id=a.tid, party_id=a.pid, role="admin")
    student = make_person_party(
        a.admin, tenant_id=a.tid, email=f"{uuid4().hex}@a.edu", first_name="Student", last_name="One"
    )
    grant_std(a.admin, tenant_id=a.tid, party_id=student.id)
    fiber, network = [
        Course(
            tenant_id=a.tid,
            slug=uuid4().hex,
            title=name,
            discipline="networking",
            source_ref="test",
            version=1,
            listed=True,
            status="published",
        )
        for name in ("Fiber", "Network Foundation")
    ]
    cohort = Cohort(tenant_id=a.tid, name="Fiber", discipline="networking", status="active")
    a.admin.add_all([fiber, network, cohort])
    a.admin.flush()
    a.admin.add_all(
        [
            Enrollment(
                tenant_id=a.tid, cohort_id=cohort.id, person_id=student.id, role_in_cohort="student", status="active"
            ),
            CourseOffering(tenant_id=a.tid, cohort_id=cohort.id, course_id=fiber.id, status="active"),
            CoursePrerequisite(tenant_id=a.tid, course_id=fiber.id, requires_course_id=network.id),
        ]
    )
    a.admin.commit()
    args = (a.db, a.tid, student.id, fiber.id)
    request = make_request(a.tenant, a.token)
    request.scope["method"] = "POST"
    with pytest.raises(HTTPException) as invalid:
        prerequisites.submit(*args, uuid4())
    assert invalid.value.status_code == 409
    assert prerequisites.submit(*args, network.id)
    assert not prerequisites.submit(*args, network.id)
    assert prerequisites.options(*args)[0][1] == "pending"
    (first,) = prerequisites.pending(a.db, a.tid)["requests"]
    prerequisites.review(a.db, request, a.tid, a.pid, first.id, "reject", "Contact your instructor")
    assert prerequisites.history(a.db, a.tid, 0)["decisions"][0].rejection_reason == "Contact your instructor"
    assert "Contact your instructor" in notifications.recent(a.db, tenant_id=a.tid, person_id=student.id)[0].body
    assert prerequisites.options(*args)[0][1] == "rejected"
    with pytest.raises(HTTPException) as stale:
        prerequisites.review(a.db, request, a.tid, a.pid, first.id, "approve")
    assert stale.value.status_code == 409
    assert prerequisites.submit(*args, network.id)
    (second,) = prerequisites.pending(a.db, a.tid)["requests"]
    a.db.commit()
    scope(a.db, a.tid)
    # Failure after placement creation must not leak an empty cohort or close the request.
    with monkeypatch.context() as patch:
        patch.setattr(prerequisites, "bulk_enroll", lambda *args, **kwargs: {})
        with pytest.raises(HTTPException) as failed:
            prerequisites.review(a.db, request, a.tid, a.pid, second.id, "approve")
        assert failed.value.status_code == 409
        a.db.rollback()
    scope(a.db, a.tid)
    assert a.db.scalar(text("SELECT count(*) FROM public.prerequisite_placements")) == 0
    assert prerequisites.pending(a.db, a.tid)["requests"][0].id == second.id
    monkeypatch.setattr(
        roster,
        "bulk_enrollment_policy",
        lambda db: learning.BulkEnrollmentInitialState(role_in_cohort="instructor", status="waitlisted"),
    )
    prerequisites.review(a.db, request, a.tid, a.pid, second.id, "approve")
    # A second reviewer cannot process the row during the first approval transaction.
    with Session(a.app_engine) as other:
        scope(other, a.tid)
        other.execute(text("SET LOCAL lock_timeout = '250ms'"))
        with pytest.raises(OperationalError) as locked:
            prerequisites.review(other, request, a.tid, a.pid, second.id, "approve")
        assert locked.value.orig.sqlstate == "55P03"
    assert len(notifications.recent(a.db, tenant_id=a.tid, person_id=student.id)) == 2
    cid, tid = a.db.execute(text("SELECT cohort_id,track_id FROM public.prerequisite_placements")).one()
    monkeypatch.setattr(apply, "academy_default_bank_id", lambda *args, **kwargs: uuid4())
    assert not apply._open_track_choices(a.db, a.tid)
    assert not admissions.active_intake_choices(a.db, tenant_id=a.tid)
    with pytest.raises(BadRequestError):
        admissions.submit_application(
            a.db,
            tenant_id=a.tid,
            email="other@example.test",
            first_name="Another",
            last_name="Applicant",
            cohort_id=cid,
            track_id=tid,
        )
    assert not prerequisites.pending(a.db, a.tid)["requests"]
    assert open_course_ids(a.db, tenant_id=a.tid, person_id=student.id) == {network.id, fiber.id}
    assert network.id in unmet_prerequisites(a.db, tenant_id=a.tid, person_id=student.id, course_id=fiber.id)
    assert prerequisites.options(*args)[0][1] == "open"


def test_enroll_student_detail_redirect_reports_actual_result(current_account, monkeypatch):
    from http.cookies import SimpleCookie
    from urllib.parse import unquote

    from app.web import instructor
    from app.web.responses import notice_prefix

    a = current_account
    cohort_id = uuid4()
    target = f"/instructor/cohorts/{cohort_id}"
    request = make_request(a.tenant, a.token, target + "/enroll")
    request.scope["method"] = "POST"
    request.scope["headers"].append((b"hx-request", b"true"))
    result = dict(enrolled=[a.email], reactivated=[], already_active=[], admin_required=[], not_found=[])
    monkeypatch.setattr(instructor, "bulk_enroll", lambda *args, **kwargs: result)
    response = instructor.enroll_student(cohort_id, request, a.email, "", "", target, a.login_snapshot, a.db)
    assert response.headers["HX-Redirect"] == target
    (cookie,) = SimpleCookie(response.headers["set-cookie"]).values()
    assert cookie.key.startswith(notice_prefix(request, target))
    assert unquote(cookie.value) == "1 student enrolled."
    result.update(enrolled=[], not_found=[a.email])
    response = instructor.enroll_student(cohort_id, request, a.email, "", "", target, a.login_snapshot, a.db)
    assert "HX-Redirect" not in response.headers and "set-cookie" not in response.headers
    assert b"Unknown (not enrolled)" in response.body
