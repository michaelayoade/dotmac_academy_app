"""Admin reminder history + authorized resend — GET/POST /admin/reminders.

Thin adapter over the reminder policy service: the page projects the
ReminderLog ledger joined with outbox delivery state; resend is an audited
service action. No decisions live here.

IMPORTANT: no db.commit() inside handlers — get_db owns the transaction
(a mid-handler commit clears the RLS tenant GUC).
"""

# Ported at new-composition genesis (web layer wave).

from __future__ import annotations

from uuid import UUID

from dotmac_kernel.models import Party, PartyPerson, PartyType
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_tenant
from app.models.email_outbox import EmailOutbox
from app.models.reminder import EVENT_KINDS, ReminderLog
from app.services import reminders as reminders_service
from app.services.api_identity_reads import ApiPersonView
from app.services.identity import AcademyCurrentAccount
from app.services.product_admin_access import require_reminders_admin_access
from app.web.sql_tables import export_mode, export_select, filtered_select, page
from app.web.templating import templates

router = APIRouter(
    prefix="/admin",
    dependencies=[Depends(require_tenant), Depends(require_reminders_admin_access)],
)


@router.get("/reminders", response_class=HTMLResponse)
def reminders_history(
    request: Request,
    db: Session = Depends(get_db),
    q: str | None = Query(None),
    delivery_status: str | None = Query(None, alias="status"),
    event_kind: str | None = Query(None),
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> HTMLResponse:
    tenant = require_tenant(request)
    stmt = (
        select(ReminderLog, Party.id, Party.email, PartyPerson.first_name, PartyPerson.last_name, EmailOutbox)
        .select_from(ReminderLog)
        .join(
            Party,
            (Party.id == ReminderLog.person_id) & (Party.tenant_id == ReminderLog.tenant_id),
        )
        .join(PartyPerson, PartyPerson.party_id == Party.id)
        .outerjoin(
            EmailOutbox,
            (EmailOutbox.tenant_id == ReminderLog.tenant_id) & (EmailOutbox.idempotency_key == ReminderLog.outbox_key),
        )
        .where(Party.party_type == PartyType.person)
        .where(ReminderLog.tenant_id == tenant.id)
    )
    if delivery_status:
        stmt = stmt.where(ReminderLog.status == delivery_status)
    if event_kind:
        stmt = stmt.where(ReminderLog.event_kind == event_kind)
    if q and (term := q.strip()):
        pattern = f"%{term}%"
        stmt = stmt.where(
            or_(
                Party.email.ilike(pattern),
                ReminderLog.title.ilike(pattern),
                ReminderLog.event_kind.ilike(pattern),
            )
        )
    ob = EmailOutbox
    fields = {
        "time": ReminderLog.created_at,
        "recipient": Party.email,
        "channel": ReminderLog.channel,
        "template": ReminderLog.event_kind,
        "reminder": ReminderLog.title,
        "status": ReminderLog.status,
        "delivery": case(
            (ob.sent_at.is_not(None), "Delivered"),
            (ob.last_error != "", "Retrying"),
            (ob.id.is_not(None), "Pending in outbox"),
            (ReminderLog.status != "sent", "Not emailed"),
        ),
        "sent": ob.sent_at,
        "attempts": ob.attempts,
        "error": ob.last_error,
    }
    stmt = stmt.order_by(ReminderLog.created_at.desc(), ReminderLog.id)
    stmt = filtered_select(request, "reminders", stmt, fields, ReminderLog.id)
    if export_mode(request, "reminders"):
        return export_select(
            db,
            stmt,
            fields,
            [
                "Time",
                "Recipient",
                "Channel",
                "Template / type",
                "Reminder",
                "Status",
                "Delivery",
                "Delivered at",
                "Attempts",
                "Provider error",
            ],
        )
    stmt, pagination = page(db, stmt, limit, offset)
    records = db.execute(stmt).all()
    rows = [(log, ApiPersonView(pid, address, first, last)) for log, pid, address, first, last, _ in records]
    delivery = {log.outbox_key: outbox for log, *_, outbox in records if outbox is not None}

    def reminder_count(status_value: str | None = None) -> int:
        stmt = select(func.count()).select_from(ReminderLog).where(ReminderLog.tenant_id == tenant.id)
        if status_value:
            stmt = stmt.where(ReminderLog.status == status_value)
        return int(db.scalar(stmt) or 0)

    provider_errors = int(
        db.scalar(
            select(func.count())
            .select_from(EmailOutbox)
            .where(EmailOutbox.tenant_id == tenant.id)
            .where(EmailOutbox.kind.like("reminder_%"))
            .where(EmailOutbox.last_error.is_not(None))
        )
        or 0
    )
    return templates.TemplateResponse(
        request,
        "admin/reminders.html",
        {
            "request": request,
            "rows": rows,
            "delivery": delivery,
            "event_kinds": EVENT_KINDS,
            "search_query": q or "",
            "selected_status": delivery_status or "",
            "selected_event_kind": event_kind or "",
            "metrics": {
                "total": reminder_count(),
                "sent": reminder_count("sent"),
                "queued": reminder_count("queued"),
                "errors": provider_errors,
            },
            "pagination": pagination,
        },
    )


@router.post("/reminders/{log_id}/resend", response_class=HTMLResponse)
def reminders_resend(
    log_id: UUID,
    request: Request,
    db: Session = Depends(get_db),
    person: AcademyCurrentAccount = Depends(require_reminders_admin_access),
) -> HTMLResponse:
    tenant = require_tenant(request)
    try:
        log = reminders_service.resend(db, tenant_id=tenant.id, request=request, log_id=log_id)
    except ValueError as exc:
        return HTMLResponse(f'<span class="text-sm font-semibold text-red-700">{exc}</span>')
    return HTMLResponse(f'<span class="text-sm font-semibold text-brand-700">Requeued ({log.outbox_key})</span>')
