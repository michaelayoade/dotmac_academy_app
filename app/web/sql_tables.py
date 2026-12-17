"""Apply the shared table controls to an already authorized SQLAlchemy select."""

import csv
from datetime import date
from math import isfinite
from tempfile import SpooledTemporaryFile

from fastapi.responses import StreamingResponse
from sqlalchemy import Date, DateTime, Integer, Numeric, String, cast, false, func, or_, select

from app.services.csv_reports import sanitize_cell
from app.web.pagination import pagination_context
from app.web.tables import OPERATORS, _rules


def _string(expr):
    return func.coalesce(cast(expr, String), "")


def _condition(expr, op, value):
    string = _string(expr)
    if op == "empty":
        return string == ""
    if op == "present":
        return string != ""
    if op == "contains":
        return string.icontains(value, autoescape=True)
    if value == "":
        return string == "" if op == "eq" else string != ""
    if isinstance(expr.type, (Numeric, Integer)):
        try:
            value = float(value)
        except ValueError:
            return false()
        if not isfinite(value):
            return false()
    elif isinstance(expr.type, (Date, DateTime)):
        try:
            value = date.fromisoformat(value).isoformat()
        except ValueError:
            return false()
        expr = func.substr(cast(expr, String), 1, 10)
    else:
        expr, value = func.lower(string), value.lower()
    if op == "ne":
        return or_(expr.is_(None), expr != value)
    if op == "eq":
        return expr == value
    return (string != "") & (expr >= value if op == "gte" else expr <= value)


def filtered_select(request, key, stmt, fields, tie_breaker):
    """Only mapped expressions can become SQL. Unknown fields are ignored."""
    params = request.query_params
    if params.get("table", key) != key:
        return stmt
    if search := params.get("table_q", "").strip():
        stmt = stmt.where(or_(*(_condition(expr, "contains", search) for expr in fields.values())))
    for field, op, value in _rules(params):
        if field in fields and op in OPERATORS and (value or op in {"empty", "present", "eq", "ne"}):
            stmt = stmt.where(_condition(fields[field], op, value))
    sort = params.get("sort")
    if sort in fields:
        expr = fields[sort]
        if isinstance(expr.type, String):
            expr = func.lower(expr)
        order = expr.desc() if params.get("direction") == "desc" else expr.asc()
        stmt = stmt.order_by(None).order_by(order.nulls_last(), tie_breaker)
    return stmt


def page(db, stmt, limit, offset):
    count = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery()))
    return stmt.limit(limit).offset(offset), pagination_context(total=count, limit=limit, offset=offset)


def export_mode(request, key):
    if request.query_params.get("table") == key:
        return request.query_params.get("table_export")
    return None


def csv_download(headers, rows, filename="table.csv"):
    """Finish database reads inside the tenant transaction. Spill large CSVs to disk."""
    output = SpooledTemporaryFile(max_size=1024 * 1024, mode="w+", encoding="utf-8", newline="")
    try:
        writer = csv.writer(output)
        writer.writerow([sanitize_cell(value) for value in headers])
        for row in rows:
            writer.writerow([sanitize_cell(value.isoformat() if isinstance(value, date) else value) for value in row])
        output.seek(0)
    except Exception:
        output.close()
        raise

    def chunks():
        with output:
            while chunk := output.read(65536):
                yield chunk

    return StreamingResponse(
        chunks(), media_type="text/csv", headers={"Content-Disposition": f"attachment; filename={filename}"}
    )


def export_select(db, stmt, fields, labels):
    projection = stmt.with_only_columns(*fields.values(), maintain_column_froms=True)
    return csv_download(labels, db.execute(projection.execution_options(yield_per=500)))
