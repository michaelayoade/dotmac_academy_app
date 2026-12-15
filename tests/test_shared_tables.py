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
