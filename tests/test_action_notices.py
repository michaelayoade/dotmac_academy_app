from http.cookies import SimpleCookie
from urllib.parse import unquote

import pytest
from starlette.requests import Request

from app.web.responses import NOTICE, hx_redirect


@pytest.mark.parametrize("htmx", [True, False])
def test_enrollment_notice_crosses_redirect_without_changing_target(htmx):
    headers = [(b"hx-request", b"true")] if htmx else []
    request = Request({"type": "http", "method": "POST", "headers": headers})
    target = "/instructor/cohorts/1"
    response = hx_redirect(request, target, message="1 student enrolled.")
    assert response.status_code == (200 if htmx else 303)
    assert response.headers["HX-Redirect" if htmx else "Location"] == target
    notice = SimpleCookie(response.headers["set-cookie"])[NOTICE]
    assert unquote(notice.value) == "1 student enrolled."
    assert notice["httponly"] and notice["max-age"] == "60"
    assert "set-cookie" not in hx_redirect(request, target).headers


def test_notice_survives_partial_then_is_displayed_and_cleared(monkeypatch):
    from starlette.responses import HTMLResponse

    from app.web import templating

    monkeypatch.setattr(templating, "nav_context", lambda request: {})
    monkeypatch.setattr(templating, "template_globals", lambda: {})
    monkeypatch.setattr(templating, "academy_tz_label", lambda: "UTC")

    def render(request, name, context, **kwargs):
        from markupsafe import escape

        return HTMLResponse(escape(context.get("action_notice", "")))

    monkeypatch.setattr(templating, "render", render)
    headers = [(b"cookie", b"academy_notice=1%20student%20enrolled.")]
    partial = Request({"type": "http", "method": "GET", "headers": [*headers, (b"hx-request", b"true")]})
    assert "set-cookie" not in templating.templates.TemplateResponse(partial, "fragment.html", {}).headers
    page = Request({"type": "http", "method": "GET", "headers": headers})
    result = templating.templates.TemplateResponse(page, "base.html", {})
    assert result.body == b"1 student enrolled."
    assert "Max-Age=0" in result.headers["set-cookie"]
