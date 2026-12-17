"""Request a missing course. Learning still decides when each course opens."""

from uuid import UUID, uuid4

import dotmac_learning as learning
from dotmac_learning.models import Course
from dotmac_learning.participation_models import Cohort, Enrollment
from fastapi import HTTPException, Request
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.services.api_identity_reads import existing_people, get_person
from app.services.entitlements import open_course_ids, unmet_prerequisites
from app.services.notifications import notify
from app.services.roster import bulk_enroll
from app.services.tracks import create_cohort_track, list_cohort_tracks


def _missing(db, tenant_id, person_id, source_id):
    opened = open_course_ids(db, tenant_id=tenant_id, person_id=person_id)
    if source_id not in opened:
        raise HTTPException(403, "This course is no longer available to the student.")
    ids = unmet_prerequisites(db, tenant_id=tenant_id, person_id=person_id, course_id=source_id)
    courses = db.scalars(
        select(Course)
        .where(
            Course.tenant_id == tenant_id,
            Course.id.in_(ids),
            Course.id != source_id,
            Course.status.in_(("published", "completed")),
        )
        .order_by(Course.title)
    )
    return opened, {course.id: course for course in courses}


def options(db: Session, tenant_id: UUID, person_id: UUID, source_id: UUID):
    opened, courses = _missing(db, tenant_id, person_id, source_id)
    rows = db.execute(
        text("""
        SELECT DISTINCT ON (required_id) required_id, status FROM public.prerequisite_requests
        WHERE tenant_id=:tenant AND person_id=:person ORDER BY required_id, requested_at DESC
    """),
        {"tenant": tenant_id, "person": person_id},
    )
    statuses = dict(rows.tuples().all())
    return [(course, "open" if key in opened else statuses.get(key)) for key, course in courses.items()]


def submit(db: Session, tenant_id: UUID, person_id: UUID, source_id: UUID, required_id: UUID) -> bool:
    opened, courses = _missing(db, tenant_id, person_id, source_id)
    if required_id not in courses or required_id in opened:
        raise HTTPException(409, "This course is not a missing prerequisite.")
    return (
        db.scalar(
            text("""
        INSERT INTO public.prerequisite_requests (id,tenant_id,person_id,source_id,required_id)
        VALUES (:id,:tenant,:person,:source,:required)
        ON CONFLICT (tenant_id,person_id,required_id) WHERE status='pending' DO NOTHING RETURNING id
    """),
            {"id": uuid4(), "tenant": tenant_id, "person": person_id, "source": source_id, "required": required_id},
        )
        is not None
    )


def pending(db: Session, tenant_id: UUID):
    rows = db.execute(
        text("""
        SELECT r.id, r.person_id, r.requested_at, s.title AS source, c.title AS required
        FROM public.prerequisite_requests r
        JOIN mod_learning.courses s ON s.tenant_id=r.tenant_id AND s.id=r.source_id
        JOIN mod_learning.courses c ON c.tenant_id=r.tenant_id AND c.id=r.required_id
        WHERE r.tenant_id=:tenant AND r.status='pending' ORDER BY r.requested_at
    """),
        {"tenant": tenant_id},
    ).all()
    people = existing_people(db, tenant_id=tenant_id, person_ids={row.person_id for row in rows}) if rows else []
    return {"requests": rows, "students": {p.id: p for p in people}}


def _placement(db, tenant_id, course):
    # Serialize the first two approvals for a course, even for different students.
    db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": course.id.int >> 65})
    previous = db.execute(
        text("""
        SELECT cohort_id,track_id FROM public.prerequisite_placements
        WHERE tenant_id=:tenant AND required_id=:required
        ORDER BY created_at DESC LIMIT 1
    """),
        {"tenant": tenant_id, "required": course.id},
    ).first()
    if previous and db.scalar(
        select(Cohort.id).where(
            Cohort.tenant_id == tenant_id, Cohort.id == previous.cohort_id, Cohort.status == "active"
        )
    ):
        for item in list_cohort_tracks(db, tenant_id=tenant_id, cohort_id=previous.cohort_id):
            if item["track"].id == previous.track_id and [c.id for c in item["courses"]] == [course.id]:
                return previous.cohort_id, previous.track_id

    # A separate one-course track preserves the student's original track and gates.
    name = f"Prerequisite - {course.title}"[:100]
    before = set(db.new)
    learning.create_cohort(
        db, learning.CreateCohortCommand(tenant_id=tenant_id, name=name, discipline=course.discipline)
    )
    (cohort,) = (obj for obj in db.new if isinstance(obj, Cohort) and obj not in before)
    db.flush()
    track = create_cohort_track(db, tenant_id=tenant_id, cohort_id=cohort.id, name=name, course_ids=[course.id])
    db.execute(
        text("""INSERT INTO public.prerequisite_placements (tenant_id,cohort_id,track_id,required_id)
                       VALUES (:tenant,:cohort,:track,:course)"""),
        {"tenant": tenant_id, "cohort": cohort.id, "track": track.id, "course": course.id},
    )
    return cohort.id, track.id


def review(
    db: Session, request: Request, tenant_id: UUID, actor_id: UUID, request_id: UUID, decision: str, reason: str = ""
):
    reason = reason.strip() if decision == "reject" else ""
    if len(reason) > 500:
        raise HTTPException(400, "The rejection reason must be at most 500 characters.")
    if decision not in ("approve", "reject"):
        raise HTTPException(400, "Choose approve or reject.")
    params = {"tenant": tenant_id, "id": request_id}
    row = db.execute(
        text("""
        SELECT r.person_id,r.source_id,r.required_id,c.title,c.slug FROM public.prerequisite_requests r
        JOIN mod_learning.courses c ON c.tenant_id=r.tenant_id AND c.id=r.required_id
        WHERE r.tenant_id=:tenant AND r.id=:id AND r.status='pending' FOR UPDATE OF r
    """),
        params,
    ).first()
    if not row:
        raise HTTPException(409, "This request is no longer pending.")
    cohort_id = track_id = None
    if decision == "approve":
        opened, courses = _missing(db, tenant_id, row.person_id, row.source_id)
        if row.required_id not in courses:
            raise HTTPException(409, "The prerequisite has changed. Reject this stale request.")
        if row.required_id not in opened:
            student = get_person(db, tenant_id=tenant_id, person_id=row.person_id)
            if not student or not student.email:
                raise HTTPException(409, "The student needs an account email before enrollment.")
            cohort_id, track_id = _placement(db, tenant_id, courses[row.required_id])
            bulk_enroll(
                db,
                request=request,
                tenant_id=tenant_id,
                cohort_id=cohort_id,
                track_id=track_id,
                emails=[student.email],
                student_only=True,
            )
            enrolled = db.scalar(
                select(Enrollment.id).where(
                    Enrollment.tenant_id == tenant_id,
                    Enrollment.cohort_id == cohort_id,
                    Enrollment.person_id == row.person_id,
                    Enrollment.track_id == track_id,
                    Enrollment.role_in_cohort == "student",
                    Enrollment.status == "active",
                )
            )
            if not enrolled or row.required_id not in open_course_ids(db, tenant_id=tenant_id, person_id=row.person_id):
                raise HTTPException(
                    409,
                    "Enrollment did not open the prerequisite. Check the student's account and course availability.",
                )
    db.execute(
        text("""
        UPDATE public.prerequisite_requests SET status=:status, reviewed_by=:actor, reviewed_at=clock_timestamp(),
            rejection_reason=:reason,
            cohort_id=:cohort, track_id=:track WHERE tenant_id=:tenant AND id=:id
    """),
        {
            **params,
            "status": "approved" if decision == "approve" else "rejected",
            "actor": actor_id,
            "reason": reason or None,
            "cohort": cohort_id,
            "track": track_id,
        },
    )

    approved = decision == "approve"
    notify(
        db,
        tenant_id=tenant_id,
        person_id=row.person_id,
        kind="prerequisite_decision",
        title="Prerequisite request approved" if approved else "Prerequisite request rejected",
        body=f"You are enrolled in {row.title}."
        if approved
        else f"Your request for {row.title} was rejected. {reason}".strip(),
        link=f"/courses/{row.slug}" if approved else "/courses",
    )


def history(db: Session, tenant_id: UUID, offset: int):
    rows = db.execute(
        text("""
        SELECT r.person_id,r.reviewed_at,r.status,r.rejection_reason,c.title AS required,s.title AS source
        FROM public.prerequisite_requests r
        JOIN mod_learning.courses c ON c.tenant_id=r.tenant_id AND c.id=r.required_id
        JOIN mod_learning.courses s ON s.tenant_id=r.tenant_id AND s.id=r.source_id
        WHERE r.tenant_id=:tenant AND r.status<>'pending'
        ORDER BY r.reviewed_at DESC,r.id LIMIT 26 OFFSET :offset
    """),
        {"tenant": tenant_id, "offset": offset},
    ).all()
    people = existing_people(db, tenant_id=tenant_id, person_ids={row.person_id for row in rows}) if rows else []
    return {"decisions": rows[:25], "more": len(rows) > 25, "offset": offset, "students": {p.id: p for p in people}}
