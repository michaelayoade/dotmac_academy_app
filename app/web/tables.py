"""Shared queries for authorized table projections."""

from __future__ import annotations

import csv
import json
from datetime import date, datetime
from io import StringIO
from math import isfinite
from types import SimpleNamespace

from fastapi.responses import Response
from jinja2 import Undefined

from app.services.csv_reports import sanitize_cell
from app.web.pagination import pagination_context

PAGE_SIZES = (10, 25, 50)
OPERATORS = {
    "contains": "Contains",
    "eq": "Equals",
    "ne": "Does not equal",
    "gte": "At least / on or after",
    "lte": "At most / on or before",
    "empty": "Is empty",
    "present": "Is not empty",
}
_PARAMETERS = (
    "table",
    "table_q",
    "field",
    "op",
    "value",
    "rule",
    "sort",
    "direction",
    "table_export",
    "limit",
    "offset",
)


def table_needs_full_result(request):
    # shortcut: shared filters scan authorized projections in memory until a large table needs a SQL-backed adapter.
    params = request.query_params
    return any(params.get(name) for name in ("table_q", "sort", "table_export")) or any(
        params.getlist("field") + params.getlist("rule")
    )


def _rules(params):
    yield from zip(params.getlist("field"), params.getlist("op"), params.getlist("value"), strict=False)
    for raw in params.getlist("rule"):
        try:
            rule = json.loads(raw)
        except (ValueError, RecursionError):
            continue
        if isinstance(rule, list) and len(rule) == 3 and all(isinstance(value, str) for value in rule):
            yield rule


def _value(value):
    if value is None or isinstance(value, Undefined):
        return ""
    return value


def _text(value):
    return value.isoformat() if isinstance(value, (date, datetime)) else str(value)


def _ordered(value):
    return (0, value) if isinstance(value, (float, int)) else (1, _text(value).casefold())


def _matches(value, op, expected):
    if op == "empty":
        return value == ""
    if op == "present":
        return value != ""
    if op in {"eq", "ne", "gte", "lte"} and isinstance(value, (float, int)):
        try:
            expected = float(expected)
        except ValueError:
            return op == "ne"
        if not isfinite(expected):
            return False
        return {
            "eq": value == expected,
            "ne": value != expected,
            "gte": value >= expected,
            "lte": value <= expected,
        }[op]
    if isinstance(value, datetime) and op in {"eq", "ne", "gte", "lte"}:
        try:
            expected = date.fromisoformat(expected).isoformat()
        except ValueError:
            pass
        else:
            value = value.date()
    actual = _text(value).casefold()
    expected = expected.casefold()
    if op in {"gte", "lte"} and not actual:
        return False
    return {
        "contains": expected in actual,
        "eq": expected == actual,
        "ne": expected != actual,
        "gte": actual >= expected,
        "lte": actual <= expected,
    }[op]


def _positive_int(value, default):
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return default


def prepare_table(request, key, columns, records, *, pagination=None, legacy=None, export_handler=None, extras=()):
    """Use the same field definitions for search, filtering, ordering and export.

    Records hold the original row plus an explicit tuple of user-visible field
    values. Some existing routes supply a pre-paginated default result.
    """
    params = request.query_params
    if legacy is None:
        legacy = tuple((name, value) for name, value in params.multi_items() if name not in _PARAMETERS)
        reset_keys = _PARAMETERS
    else:
        reset_keys = (*_PARAMETERS, *(name for name, _ in legacy))
    active = params.get("table", key) == key
    names = dict(columns)
    indices = {name: index for index, name in enumerate(names)}
    search = params.get("table_q", "").strip() if active else ""
    sort = params.get("sort") if active else None
    descending = active and params.get("direction") == "desc"
    filters = (
        [
            (field, op, value)
            for field, op, value in _rules(params)
            if field in indices and op in OPERATORS and (value or op in {"empty", "present", "eq", "ne"})
        ]
        if active
        else []
    )
    matches = []
    needle = search.casefold()
    for obj, cells in records:
        values = tuple(_value(cell) for cell in cells)
        if needle and not any(needle in _text(value).casefold() for value in values):
            continue
        if all(_matches(values[indices[field]], op, value) for field, op, value in filters):
            matches.append((obj, values))
    if sort in indices:
        matches.sort(key=lambda entry: _ordered(entry[1][indices[sort]]), reverse=descending)
    if pagination is None:
        limit = min(100, max(1, _positive_int(params.get("limit") if active else None, 25)))
        offset = _positive_int(params.get("offset") if active else None, 0)
        pagination = pagination_context(total=len(matches), limit=limit, offset=offset)
        rows = matches[offset : offset + limit]
    else:
        rows = matches
    url = request.url if active else request.url.remove_query_params(_PARAMETERS)
    hidden = [("table", key), *legacy]
    if search:
        hidden.append(("table_q", search))
    if sort in indices:
        hidden.extend((("sort", sort), ("direction", "desc" if descending else "asc")))
    for field, op, value in filters:
        hidden.append(("rule", json.dumps([field, op, value], ensure_ascii=False)))
    return SimpleNamespace(
        key=key,
        columns=columns,
        extras=[(name, names[name], indices[name]) for name in extras],
        operators=OPERATORS,
        rows=[obj for obj, _ in rows],
        cell_values=[[_text(value) for value in values] for _, values in rows] if extras else [],
        pagination=pagination,
        page_sizes=tuple(sorted({*PAGE_SIZES, pagination["limit"]})),
        request=SimpleNamespace(url=url.include_query_params(table=key)),
        params=hidden,
        legacy=legacy,
        search=search,
        sort=sort,
        descending=descending,
        filters=filters,
        clear_url=url.remove_query_params(reset_keys),
        export_url=url.remove_query_params(("limit", "offset")).include_query_params(table=key, table_export="1"),
        export_rows=matches if params.get("table") == key and params.get("table_export") else None,
        export_handler=export_handler,
        export_mode=params.get("table_export"),
    )


def table_csv(view):
    if view.export_handler and view.export_mode in {"applications", "invitations"}:
        return view.export_handler([obj for obj, _ in view.export_rows], view.export_mode)
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow([sanitize_cell(label) for _, label in view.columns])
    writer.writerows(
        [sanitize_cell(_text(cell) if isinstance(cell, (date, datetime)) else cell) for cell in row]
        for _, row in view.export_rows
    )
    return Response(
        output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=table.csv"},
    )
