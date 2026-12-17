"""The same query drives record selection, pagination links and matching exports."""

import csv
from datetime import UTC, datetime
from io import StringIO
from urllib.parse import urlencode

from fastapi import Request

from app.web.tables import prepare_table, table_csv

FIELDS = (("name", "Name"), ("score", "Score"), ("date", "Date"), ("note", "Note"))
ROWS = [
    ("one", ("=Alpha", 9.0, datetime(2026, 12, 15, 18, tzinfo=UTC), "")),
    ("two", ("Beta", 10, datetime(2026, 12, 16, tzinfo=UTC), "hello")),
    ("three", ("Gamma", 11, datetime(2026, 12, 15, 23, tzinfo=UTC), "")),
    ("four", ("Delta", 0, datetime(2026, 12, 14, tzinfo=UTC), "")),
]


def _request(**params):
    return Request(
        {
            "type": "http",
            "scheme": "https",
            "server": ("academy.test", 443),
            "path": "/records",
            "query_string": urlencode(params, doseq=True).encode(),
            "headers": [],
        }
    )


def test_filters_before_pagination_and_exports_all_matching_rows():
    params = {
        "table": "sample",
        "field": ["score", "date", "note"],
        "op": ["gte", "lte", "empty"],
        "value": ["9", "2026-12-15", ""],
        "sort": "score",
        "direction": "desc",
        "limit": 1,
    }
    view = prepare_table(_request(**params), "sample", FIELDS, ROWS, extras=("note",))
    assert view.rows == ["three"]
    assert view.pagination["total"] == 2
    assert view.cell_values[0][-1] == ""
    follow = dict(view.params)
    follow["rule"] = [value for key, value in view.params if key == "rule"]
    following = prepare_table(_request(**follow, limit=1, offset=1), "sample", FIELDS, ROWS)
    assert following.rows == ["one"]
    assert len(following.filters) == 3
    export = prepare_table(_request(**params, table_export=1), "sample", FIELDS, ROWS)
    content = list(csv.reader(StringIO(table_csv(export).body.decode())))
    assert content[0] == ["Name", "Score", "Date", "Note"]
    assert [row[0] for row in content[1:]] == ["Gamma", "'=Alpha"]


def test_other_tables_and_unknown_fields_keep_their_defaults():
    request = _request(table="sample", table_q="missing", table_export=1, limit=1)
    other = prepare_table(request, "other", FIELDS, ROWS)
    assert other.rows == ["one", "two", "three", "four"]
    assert other.export_rows is None
    assert "table_q" not in other.request.url.query
    request = _request(field=["internal", "score"], op=["contains", "eq"], value=["hidden", "9"])
    assert prepare_table(request, "sample", FIELDS, ROWS).rows == ["one"]


def test_sql_filters_and_orders_before_limit_and_exports_in_batches():
    import asyncio

    from sqlalchemy import Column, Integer, MetaData, String, Table, create_engine, select
    from sqlalchemy.orm import Session

    from app.web.sql_tables import export_select, filtered_select, page

    engine = create_engine("sqlite://")
    people = Table(
        "people", MetaData(), Column("id", Integer, primary_key=True), Column("city", String), Column("years", Integer)
    )
    people.metadata.create_all(engine)
    with Session(engine) as db:
        db.execute(people.insert(), [dict(city="Lagos" if i % 2 else "Abuja", years=i) for i in range(10000)])
        fields = {"city": people.c.city, "years": people.c.years}
        req = _request(table_q="LAG", field=["years"], op=["gte"], value=["1000"], sort="years", direction="desc")
        stmt = filtered_select(req, "sample", select(people), fields, people.c.id)
        limited, pagination = page(db, stmt, 10, 10)
        assert pagination["total"] == 4500
        assert "LIMIT" in str(limited) and "OFFSET" in str(limited)
        assert [r.years for r in db.execute(limited)] == list(range(9979, 9959, -2))
        response = export_select(db, stmt, fields, ["City", "Years"])

    async def collect():
        return "".join([part async for part in response.body_iterator])

    assert len(asyncio.run(collect()).splitlines()) == 4501


def test_application_registry_covers_profile_and_excludes_private_data():
    from app.web.applications import _applicant_fields

    fields = _applicant_fields()
    assert {
        "city",
        "state",
        "highest_qualification",
        "field_of_study",
        "years_experience",
        "current_role",
        "has_device",
        "has_internet",
        "can_work_at_height",
        "available_from",
        "email",
        "phone",
    } <= fields.keys()
    assert not {"assessment_answers", "assessment_token_hash", "onboarding_token_hash"} & fields.keys()
