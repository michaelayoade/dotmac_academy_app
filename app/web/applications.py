"""Admin applications page - stored applicant intake records."""

# Ported at new-composition genesis (web layer wave).

from __future__ import annotations

import csv
from datetime import date
from typing import Annotated, TypedDict
from urllib.parse import urlencode
from uuid import UUID

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_tenant
from app.models.admissions import APPLICANT_STATUSES, Applicant
from app.models.email_outbox import EmailOutbox
from app.services import admissions as admissions_service
from app.services import prerequisites
from app.services.api_identity_reads import newest_applicant_invitation_event
from app.services.csv_reports import sanitize_cell
from app.services.identity import AcademyCurrentAccount
from app.services.web_auth import require_web_role
from app.web.pagination import pagination_context
from app.web.responses import hx_redirect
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
    limit: int = Field(default=8, ge=1, le=100)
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


def _applications_csv(applicants: list[Applicant], db: Session, *, include_invitation: bool) -> str:
    from io import StringIO

    buf = StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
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
    writer.writerow([sanitize_cell(c) for c in columns + (invite_columns if include_invitation else [])])
    for applicant in applicants:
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
        writer.writerow([sanitize_cell(c) for c in row])
    return buf.getvalue()


@router.get("", response_class=HTMLResponse)
def applications_page(
    request: Request,
    query: Annotated[ApplicationPageQuery, Query()],
    db: Session = Depends(get_db),
):
    search = query.applicant_search()
    filter_error = query.filter_error(search["applied_from"], search["applied_to"])
    if filter_error:
        applicants = []
        total = 0
    else:
        total = admissions_service.count_applicants(db, **search)
        applicants = admissions_service.list_applicants(
            db,
            limit=query.limit,
            offset=query.offset,
            **search,
        )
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
            "applicants": applicants,
            "filter_error": filter_error,
            "statuses": APPLICANT_STATUSES,
            "filters": query,
            "filter_params": filter_params,
            "export_query": urlencode(filter_params),
            "invitation_export_query": urlencode((*filter_params, ("include_invitation", "true"))),
            "unassigned_program": admissions_service.UNASSIGNED_PROGRAM,
            **admissions_service.applicant_filter_options(db),
            "metrics": application_metrics,
            "pagination": pagination_context(total=total, limit=query.limit, offset=query.offset),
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
    applicants = admissions_service.list_applicants(db, **search)
    return Response(
        content=_applications_csv(applicants, db, include_invitation=query.include_invitation),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=applications.csv"},
    )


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
def prerequisite_requests(request: Request, db: Session = Depends(get_db)):
    return templates.TemplateResponse(
        request, "admin/prerequisites.html", prerequisites.pending(db, require_tenant(request).id)
    )


@router.post("/prerequisites/{request_id}/{decision}")
def review_prerequisite(
    request_id: UUID,
    decision: str,
    request: Request,
    actor: AcademyCurrentAccount = Depends(require_web_role("admin")),
    db: Session = Depends(get_db),
):
    prerequisites.review(db, request, require_tenant(request).id, actor.id, request_id, decision)
    return hx_redirect(
        request,
        "/admin/applications/prerequisites",
        message="Prerequisite approved. Student enrolled."
        if decision == "approve"
        else "Prerequisite request rejected.",
    )
