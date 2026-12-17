"""Admin applications page - stored applicant intake records."""

# Ported at new-composition genesis (web layer wave).

from __future__ import annotations

from datetime import date
from typing import Annotated, TypedDict
from uuid import UUID

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import Field
from sqlalchemy import and_, case, func, select
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_tenant
from app.models.admissions import Applicant
from app.models.email_outbox import EmailOutbox
from app.services import admissions as admissions_service
from app.services import prerequisites
from app.services.api_identity_reads import newest_applicant_invitation_event
from app.services.identity import AcademyCurrentAccount
from app.services.web_auth import require_web_role
from app.web.pagination import pagination_context
from app.web.responses import hx_redirect
from app.web.sql_tables import csv_download, export_mode, export_select, filtered_select, page
from app.web.templating import templates

router = APIRouter(
    prefix="/admin/applications",
    dependencies=[Depends(require_tenant), Depends(require_web_role("admin"))],
)


def _parse_optional_date(value: str | None, field: str) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid {field} date.") from exc


class ApplicantSearch(TypedDict):
    status: str | None
    search: str | None
    applied_from: date | None
    applied_to: date | None
    rank_by_score: bool
    include_invalid: bool
    table_filters: admissions_service.ApplicantTableFilters


class ApplicationQuery(admissions_service.ApplicantTableFilters):
    status: str = ""
    q: str = ""
    applied_from: str = ""
    applied_to: str = ""
    rank: bool = False

    def applicant_search(self) -> ApplicantSearch:
        return {
            "status": self.status or None,
            "search": self.q or None,
            "applied_from": _parse_optional_date(self.applied_from, "from"),
            "applied_to": _parse_optional_date(self.applied_to, "to"),
            "rank_by_score": self.rank,
            "include_invalid": self.assessment_validity == "invalid",
            "table_filters": self,
        }

    def filter_error(self, from_date: date | None, to_date: date | None) -> str | None:
        if from_date is not None and to_date is not None and from_date > to_date:
            return "Start date must be before or the same as end date."
        if self.score_min is not None and self.score_max is not None and self.score_min > self.score_max:
            return "Minimum assessment score must be at or below the maximum score."
        return None


class ApplicationPageQuery(ApplicationQuery):
    limit: int = Field(default=25, ge=1, le=100)
    offset: int = Field(default=0, ge=0)


class ApplicationExportQuery(ApplicationQuery):
    include_invitation: bool = False


def _invitation_export_info(db: Session, applicant: Applicant) -> dict[str, str]:
    invite = db.scalars(
        select(EmailOutbox)
        .where(EmailOutbox.tenant_id == applicant.tenant_id)
        .where(EmailOutbox.recipient == applicant.email)
        .where(EmailOutbox.kind.in_(("entrance_invite", "onboarding_invite", "enrollment_welcome")))
        .order_by(EmailOutbox.created_at.desc())
    ).first()
    event = newest_applicant_invitation_event(db, tenant_id=applicant.tenant_id, applicant_id=applicant.id)
    status = "not_sent"
    sent_date = ""
    method = ""
    if invite is not None:
        status = invite.status
        sent_date = (invite.sent_at or invite.created_at).isoformat()
        method = "email"
    source = ""
    if event is not None:
        source = str((event.details or {}).get("source") or event.action)
    elif applicant.source:
        source = applicant.source
    return {
        "Invitation Status": status,
        "Invitation Sent Date": sent_date,
        "Invitation Expiry": applicant.assessment_deadline.isoformat() if applicant.assessment_deadline else "",
        "Invitation Method": method,
        "How Invited": source,
    }


def _csv_response(applicants, db: Session, *, include_invitation: bool) -> Response:
    columns = [
        "First Name",
        "Last Name",
        "Email",
        "Phone",
        "Program",
        "Status",
        "Applied On",
        "Source",
        "Assessment Score",
        "Assessment Taken At",
    ]
    invite_columns = [
        "Invitation Status",
        "Invitation Sent Date",
        "Invitation Expiry",
        "Invitation Method",
        "How Invited",
    ]

    def record(applicant):
        row = [
            applicant.first_name,
            applicant.last_name,
            applicant.email,
            applicant.phone or "",
            applicant.program or "",
            applicant.status,
            applicant.applied_on.isoformat() if applicant.applied_on else "",
            applicant.source or "",
            "" if applicant.assessment_score is None else f"{applicant.assessment_score:.4f}",
            applicant.assessment_taken_at.isoformat() if applicant.assessment_taken_at else "",
        ]
        if include_invitation:
            info = _invitation_export_info(db, applicant)
            row.extend(info[col] for col in invite_columns)
        return row

    return csv_download(
        columns + (invite_columns if include_invitation else []), map(record, applicants), "applications.csv"
    )


def _applicant_fields():
    """Allow only admissions business fields, never tokens, raw answers or internal sync data."""
    a = Applicant
    complete = and_(*(getattr(a, name).is_not(None) for name in a.REQUIRED_PROFILE))
    fields = {
        "name": ("Applicant name", a.first_name + " " + a.last_name),
        "email": ("Email", a.email),
        "phone": ("Phone", a.phone),
        "program": ("Cohort program", func.coalesce(func.nullif(a.program, ""), "Not assigned")),
        "applied": ("Applied date", a.applied_on),
        "score": ("Assessment score (%)", a.assessment_score * 100),
        "status": ("Status", a.status),
        "profile": ("Profile", case((complete, "Complete"), else_="Incomplete")),
        "assessment": ("Assessment", case((a.assessment_taken_at.is_not(None), "Taken"), else_="Not taken")),
        "level": ("Assessment level", a.assessment_level),
        "validity": (
            "Assessment validity",
            case(
                (a.assessment_taken_at.is_(None), None),
                (a.assessment_valid.is_(None), "Unverified"),
                (a.assessment_valid, "Valid"),
                else_="Invalid",
            ),
        ),
        "assessed_at": ("Assessment date", a.assessment_taken_at),
        "invalid_reason": ("Invalid assessment reason", a.assessment_invalid_reason),
        "source": ("Source", a.source),
    }
    for name in (
        "first_name",
        "last_name",
        "date_of_birth",
        "state",
        "city",
        "highest_qualification",
        "field_of_study",
        "years_experience",
        "current_role",
        "available_from",
        "heard_from",
        "cv_url",
        "invite_sent_at",
        "assessment_deadline",
        "assessment_started_at",
        "assessment_elapsed_seconds",
        "assessment_reset_count",
        "external_ref",
        "cohort_id",
        "track_id",
    ):
        fields[name] = (name.replace("_", " ").capitalize(), getattr(a, name))
    for name in ("has_device", "has_internet", "can_work_at_height", "assessment_time_exceeded"):
        col = getattr(a, name)
        fields[name] = (name.replace("_", " ").capitalize(), case((col, "Yes"), (~col, "No")))
    return fields


@router.get("", response_class=HTMLResponse)
def applications_page(
    request: Request,
    query: Annotated[ApplicationPageQuery, Query()],
    db: Session = Depends(get_db),
):
    search = query.applicant_search()
    registry = _applicant_fields()
    columns = [(name, label) for name, (label, _) in registry.items()]
    fields = {name: expr for name, (_, expr) in registry.items()}
    mode = export_mode(request, "applications")
    filter_error = query.filter_error(search["applied_from"], search["applied_to"])
    if filter_error:
        if mode:
            raise HTTPException(400, filter_error)
        records = []
        pagination = pagination_context(total=0, limit=query.limit, offset=query.offset)
    else:
        stmt = filtered_select(
            request, "applications", admissions_service.applicant_select(**search), fields, Applicant.id
        )
        if mode in ("applications", "invitations"):
            return _csv_response(
                db.scalars(stmt.execution_options(yield_per=500)), db, include_invitation=mode == "invitations"
            )
        if mode:
            return export_select(db, stmt, fields, [label for _, label in columns])
        stmt, pagination = page(db, stmt, query.limit, query.offset)
        records = [(row[0], row[1:]) for row in db.execute(stmt.add_columns(*fields.values()))]
    filter_params = tuple(
        (name, "true" if value is True else str(value))
        for name, value in query.model_dump(exclude={"limit", "offset"}, exclude_defaults=True).items()
    )
    application_metrics = {
        "total": admissions_service.count_applicants(db),
        "screened": admissions_service.count_applicants(db, status="screened"),
    }

    return templates.TemplateResponse(
        request,
        "admin/applications.html",
        {
            "request": request,
            "applicants": [obj for obj, _ in records],
            "application_columns": columns,
            "application_records": records,
            "filter_error": filter_error,
            "filters": query,
            "filter_params": filter_params,
            "metrics": application_metrics,
            "pagination": pagination,
        },
    )


@router.get("/export.csv")
def applications_export(
    query: Annotated[ApplicationExportQuery, Query()],
    db: Session = Depends(get_db),
):
    search = query.applicant_search()
    if filter_error := query.filter_error(search["applied_from"], search["applied_to"]):
        raise HTTPException(status_code=400, detail=filter_error)
    applicants = db.scalars(admissions_service.applicant_select(**search).execution_options(yield_per=500))
    return _csv_response(applicants, db, include_invitation=query.include_invitation)


@router.get("/{applicant_id:uuid}", response_class=HTMLResponse)
def application_detail(
    applicant_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
):
    applicant = admissions_service.get_applicant(db, applicant_id=applicant_id)
    return templates.TemplateResponse(
        request,
        "admin/application_detail.html",
        {
            "request": request,
            "applicant": applicant,
            "actions": admissions_service.admin_review_actions(
                applicant,
                placement_ready=admissions_service.has_active_intake(
                    db,
                    applicant=applicant,
                ),
            ),
            "intake_choices": admissions_service.active_intake_choices(
                db,
                tenant_id=applicant.tenant_id,
            ),
            "history": admissions_service.applicant_transition_history(db, applicant=applicant),
        },
    )


@router.post("/{applicant_id:uuid}/intake")
def application_intake(
    applicant_id: UUID,
    request: Request,
    intake_choice: str = Form(...),
    reason: str = Form(""),
    actor: AcademyCurrentAccount = Depends(require_web_role("admin")),
    db: Session = Depends(get_db),
):
    try:
        cohort_raw, track_raw = intake_choice.split(":", 1)
        cohort_id, track_id = UUID(cohort_raw), UUID(track_raw)
    except (AttributeError, ValueError):
        raise HTTPException(status_code=400, detail="Choose an active cohort and track.") from None
    admissions_service.assign_applicant_intake(
        db,
        applicant_id=applicant_id,
        cohort_id=cohort_id,
        track_id=track_id,
        request=request,
        reason=reason.strip() or None,
    )
    return hx_redirect(request, f"/admin/applications/{applicant_id}", message="Application intake saved.")


@router.post("/{applicant_id:uuid}/action")
def application_action(
    applicant_id: UUID,
    request: Request,
    action: str = Form(...),
    reason: str = Form(""),
    extend_access: bool = Form(False),
    actor: AcademyCurrentAccount = Depends(require_web_role("admin")),
    db: Session = Depends(get_db),
):
    if action == "resend_invitation" and extend_access:
        admissions_service.resend_applicant_invitation(
            db,
            applicant_id=applicant_id,
            request=request,
            extend_access=True,
            reason=reason.strip() or None,
        )
    else:
        admissions_service.apply_admin_review_action(
            db,
            applicant_id=applicant_id,
            action=action,
            request=request,
            reason=reason.strip() or None,
        )
    return hx_redirect(request, f"/admin/applications/{applicant_id}", message="Application updated.")


@router.get("/prerequisites", response_class=HTMLResponse)
def prerequisite_requests(
    request: Request, db: Session = Depends(get_db), history: bool = False, offset: int = Query(0, ge=0)
):
    tenant_id = require_tenant(request).id
    data = prerequisites.history(db, tenant_id, offset) if history else prerequisites.pending(db, tenant_id)
    return templates.TemplateResponse(request, "admin/prerequisites.html", {"history": history, **data})


@router.post("/prerequisites/{request_id}/{decision}")
def review_prerequisite(
    request_id: UUID,
    decision: str,
    request: Request,
    reason: str = Form("", max_length=500),
    actor: AcademyCurrentAccount = Depends(require_web_role("admin")),
    db: Session = Depends(get_db),
):
    prerequisites.review(db, request, require_tenant(request).id, actor.id, request_id, decision, reason)
    return hx_redirect(
        request,
        "/admin/applications/prerequisites",
        message="Prerequisite approved. Student enrolled."
        if decision == "approve"
        else "Prerequisite request rejected.",
    )
