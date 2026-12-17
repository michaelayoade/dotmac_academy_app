"""Admin audit-log viewer — GET /admin/audit.

Admin-only (require_web_role("admin") role gate only). No platform-admin token required —
that is distinct from /admin/settings which also has a token gate.

IMPORTANT: no db.commit() inside the handler — get_db owns the transaction and
commits after the response (a mid-handler commit clears the RLS tenant GUC).
"""

# Ported at new-composition genesis (web layer wave).

from __future__ import annotations

from uuid import UUID

from dotmac_kernel.audit import AuditEvent
from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import String, case, cast, func
from sqlalchemy.orm import Session

from app.api.deps import get_db, require_tenant
from app.services.api_identity_reads import audit_actor_email, audit_event_select, existing_people, web_audit_view
from app.services.web_auth import require_web_role
from app.web.sql_tables import export_mode, export_select, filtered_select, page
from app.web.templating import templates

router = APIRouter(
    prefix="/admin",
    dependencies=[Depends(require_tenant), Depends(require_web_role("admin"))],
)


@router.get("/audit", response_class=HTMLResponse)
def audit_log(
    request: Request,
    db: Session = Depends(get_db),
    action: str | None = Query(None),
    actor_email: str | None = Query(None),
    limit: int = Query(25, ge=1, le=100),
    offset: int = Query(0, ge=0),
) -> HTMLResponse:
    """Render the admin audit-log viewer with optional action/actor filters."""
    tenant = require_tenant(request)

    # Resolve actor email → person_id for filtering (user-friendly filter).
    filter_actor_id: UUID | None = None
    actor_not_found = False
    if actor_email:
        people = existing_people(db, tenant_id=tenant.id, email=actor_email)
        person = people[0] if people else None
        if person is not None:
            filter_actor_id = person.id
        else:
            actor_not_found = True

    e = AuditEvent
    email = audit_actor_email(tenant.id)
    fields = {
        "time": e.created_at,
        "actor": func.coalesce(
            e.actor_label, case(((e.actor_type == "system") | e.actor_id.is_(None), "System"), else_="Unknown actor")
        ),
        "actor_type": e.actor_type,
        "actor_email": email,
        "actor_id": func.coalesce(e.actor_id, cast(e.actor_party_id, String)),
        "action": e.action,
        "entity_type": e.entity_type,
        "entity_id": e.entity_id,
        "details": e.details,
    }
    stmt = audit_event_select(tenant.id, action=action or None, actor_party_id=filter_actor_id).order_by(
        e.created_at.desc(), e.id
    )
    if actor_not_found:
        stmt = stmt.where(False)
    stmt = filtered_select(request, "audit", stmt, fields, e.id)
    if export_mode(request, "audit"):
        return export_select(
            db,
            stmt,
            fields,
            ["Time", "Actor", "Actor type", "Actor email", "Actor ID", "Action", "Entity type", "Entity ID", "Details"],
        )
    stmt, pagination = page(db, stmt, limit, offset)
    records = db.execute(stmt.add_columns(email)).all()
    events = [web_audit_view(event) for event, _ in records]
    actor_map = {event.actor_party_id: address for event, address in records if address is not None}

    return templates.TemplateResponse(
        request,
        "admin/audit.html",
        {
            "request": request,
            "events": events,
            "actor_map": actor_map,
            "action_filter": action or "",
            "actor_email_filter": actor_email or "",
            "pagination": pagination,
        },
    )
