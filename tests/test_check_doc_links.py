"""Validate future release links locally without weakening external link checks."""

from __future__ import annotations

import io
import json
import sys
import tomllib
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

import pytest

from tests.changelog_section import sections

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import check_doc_links as links  # noqa: E402

PUBLIC = "https://github.com/swkstudios/unifi-fabric-mcp-server/blob/"


@pytest.fixture
def project(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.7.0"\n')
    (tmp_path / "README.md").write_text("# Project\n")
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "Guide space.md").write_text(
        "# Tool categories\n## Duplicate\n## Duplicate\n"
        "```markdown\n## Fenced heading\n```\n"
        '<a id="explicit-id"></a>\n'
    )
    return tmp_path


@pytest.mark.parametrize(
    "fragment", ["", "#tool-categories", "#tool%2Dcategories", "#duplicate-1", "#explicit-id"]
)
def test_current_release_paths_and_headings_are_checked_without_http(project, fragment):
    url = PUBLIC + "v0.7.0/docs/Guide%20space.md" + fragment
    (project / "README.md").write_text(f"[guide]({url})\n")
    with patch.object(links, "probe", side_effect=AssertionError("unexpected HTTP request")):
        (result,) = links.check(project)
    assert result == {
        "url": url,
        "status": 200,
        "ok": True,
        "moved": False,
        "source": "working-tree",
    }


@pytest.mark.parametrize(
    "target, reason",
    [
        ("missing.md", "target does not exist"),
        ("docs/", "target does not exist"),
        ("docs/Guide%20space.md#missing", "fragment does not match"),
        ("docs/Guide%20space.md#fenced-heading", "fragment does not match"),
        ("../README.md", "target does not exist"),
        ("%2Fetc%2Fhosts", "target does not exist"),
    ],
)
def test_missing_release_files_and_headings_fail_without_http(project, target, reason):
    url = PUBLIC + "v0.7.0/" + target
    (project / "README.md").write_text(f"[guide]({url})\n")
    with patch.object(links, "probe", side_effect=AssertionError("unexpected HTTP request")):
        (result,) = links.check(project)
    assert result["ok"] is False
    assert result["status"] == 404
    assert reason in result["reason"]


@pytest.mark.parametrize(
    "url",
    [
        PUBLIC + "v0.6.4/docs/guide.md",
        PUBLIC + "v0.7.0rc1/docs/guide.md",
        PUBLIC + "main/docs/guide.md",
        PUBLIC + "v0.7.0/docs/guide.md?raw=1",
        (PUBLIC + "v0.7.0/docs/guide.md").replace("https:", "http:"),
        (PUBLIC + "v0.7.0/docs/guide.md").replace("swkstudios", "someone-else"),
        (PUBLIC + "v0.7.0/docs/guide.md").replace("github.com/", "github.com.example/"),
        "https://example.com/docs/guide.md#section",
    ],
)
def test_other_external_links_keep_existing_http_probe(project, url):
    (project / "README.md").write_text(f"[guide]({url})\n")
    expected = {"url": url, "status": 503, "ok": False, "moved": False}
    with patch.object(links, "probe", return_value=expected) as probe:
        assert links.check(project, retries=1, external=True) == [expected]
    probe.assert_called_once_with(url, retries=1)


def test_version_is_read_from_pyproject_and_missing_version_does_not_bypass_http(project):
    url = PUBLIC + "v1.2.3/docs/Guide%20space.md#tool-categories"
    (project / "README.md").write_text(f"[guide]({url})\n")
    (project / "pyproject.toml").write_text('[project]\nversion = "1.2.3"\n')
    with patch.object(links, "probe", side_effect=AssertionError("unexpected HTTP request")):
        assert links.check(project, external=True)[0]["ok"] is True
    (project / "pyproject.toml").write_text("[project]\n")
    with patch.object(links, "probe", return_value={"ok": False}) as probe:
        assert links.check(project, external=True) == [{"ok": False}]
    probe.assert_called_once_with(url, retries=2)


def test_release_body_and_pypi_readme_links_are_both_discovered(project):
    readme = "https://example.com/pypi-readme"
    release = PUBLIC + "v0.7.0/docs/Guide%20space.md#tool-categories"
    (project / "README.md").write_text(f"[readme]({readme})\n")
    (project / "CHANGELOG.md").write_text(
        "# Changelog\n## [Unreleased]\n[future](https://example.com/future)\n"
        f"## [0.7.0] - date\n[release]({release})\n"
        "## [0.6.4] - date\n[old](https://example.com/old)\n"
    )
    assert links.urls(project) == sorted([readme, release])


def test_rendered_release_and_pypi_docs_have_valid_current_release_links():
    """Audit both rendered entry points using their actual packaging/release inputs."""
    config = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert config["project"]["readme"] == "README.md"
    texts = links.reference_texts(ROOT)
    assert (ROOT / "README.md").read_text() in texts
    # The release body is the package version's section once it is open, else the
    # published release's: the same choice reference_texts makes.
    changelog = {
        name: body.removeprefix("\n")
        for name, _heading, body in sections((ROOT / "CHANGELOG.md").read_text())
    }
    version = config["project"]["version"]
    if version not in changelog:
        version = (ROOT / "scripts/published-version.txt").read_text().strip()
    release = changelog[version]
    assert release in texts
    rendered = [(ROOT / "README.md").read_text(), release]
    with patch.object(links, "reference_texts", return_value=rendered):
        targets = links.urls(ROOT)
    checked = [
        result
        for url in targets
        if (result := links.current_release_link(url, ROOT, version)) is not None
    ]
    assert checked, "the current release must retain absolute, tag-pinned documentation links"
    assert all(result["ok"] for result in checked), checked


def _http_error(url: str, code: int):
    return HTTPError(url, code, "status", {}, None)


def _response(url: str, **body):
    response = io.BytesIO(json.dumps(body).encode())
    response.geturl = lambda: url
    response.status = 200
    return response


def test_github_topics_url_is_checked_on_the_web(monkeypatch):
    monkeypatch.setenv("DOC_LINKS_GITHUB_TOKEN", "test-token")
    url = "https://github.com/topics/python"
    with patch.object(links, "urlopen", return_value=_response(url)) as opener:
        assert links.probe(url) == {
            "url": url,
            "status": 200,
            "ok": True,
            "moved": False,
            "destination": url,
        }
    request = opener.call_args.args[0]
    assert request.full_url == url
    assert request.get_header("Authorization") is None
    opener.assert_called_once()


@pytest.mark.parametrize("status", [429, 503])
def test_github_web_retry_honors_retry_after_and_keeps_redirects(monkeypatch, status):
    monkeypatch.setenv("DOC_LINKS_GITHUB_TOKEN", "test-token")
    url = "https://github.com/python/cpython/tree/main/LICENSE"
    destination = "https://github.com/python/cpython/blob/main/LICENSE"
    error = HTTPError(url, status, "transient", {"Retry-After": "7"}, None)

    def open_web(request, **_kwargs):
        assert request.full_url == url
        if opener.call_count == 1:
            raise error
        links._hops.codes.append(302)
        return _response(destination)

    with (
        patch.object(links, "urlopen", side_effect=open_web) as opener,
        patch.object(links.time, "sleep") as sleep,
    ):
        assert links.probe(url) == {
            "url": url,
            "status": 200,
            "ok": True,
            "moved": True,
            "destination": destination,
        }
    assert opener.call_count == 2
    sleep.assert_called_once_with(7)


@pytest.mark.parametrize(
    ("kind", "path", "api_type", "destination_kind"),
    [
        ("blob", "docs/Guide%20space.md", "file", "blob"),
        ("tree", "LICENSE", "file", "blob"),
        ("blob", "Tools", "dir", "tree"),
    ],
)
def test_exhausted_github_web_503_tries_authenticated_contents_once(
    monkeypatch, kind, path, api_type, destination_kind
):
    monkeypatch.setenv("DOC_LINKS_GITHUB_TOKEN", "test-token")
    repo = "https://github.com/python/cpython"
    target = f"{repo}/{kind}/main/{path}"
    url = target + "#section"
    api = f"https://api.github.com/repos/python/cpython/contents/{path}?ref=main"
    destination = f"{repo}/{destination_kind}/main/{path}"
    web_error = _http_error(target, 503)
    with (
        patch.object(
            links, "urlopen", side_effect=[web_error] * 3 + [_response(api, type=api_type)]
        ) as opener,
        patch.object(links.time, "sleep") as sleep,
    ):
        assert links.probe(url) == {
            "url": url,
            "status": 200,
            "ok": True,
            "moved": destination_kind != kind,
            "destination": destination,
        }
    requests = [call.args[0] for call in opener.call_args_list]
    assert [request.full_url for request in requests] == [target] * 3 + [api]
    assert [request.get_header("Authorization") for request in requests] == [
        None,
        None,
        None,
        "Bearer test-token",
    ]
    redirect = links._RecordingRedirects().redirect_request(
        requests[-1], None, 302, "moved", {}, "https://external.example/"
    )
    assert redirect.get_header("Authorization") is None
    assert [call.args[0] for call in sleep.call_args_list] == [1, 2]


@pytest.mark.parametrize("web_status", [404, 503])
def test_genuinely_missing_github_file_fails(project, monkeypatch, capsys, web_status):
    monkeypatch.setenv("DOC_LINKS_GITHUB_TOKEN", "test-token")
    monkeypatch.setattr(links, "ROOT", project)
    url = "https://github.com/python/cpython/blob/main/missing.md"
    api = "https://api.github.com/repos/python/cpython/contents/missing.md?ref=main"
    (project / "README.md").write_text(f"[missing]({url})\n")
    responses = (
        [_http_error(url, 404)]
        if web_status == 404
        else [_http_error(url, 503)] * 3 + [_http_error(api, 404)]
    )
    with (
        patch.object(links, "urlopen", side_effect=responses) as opener,
        patch.object(links.time, "sleep") as sleep,
    ):
        assert links.main(["--external"]) == 1
    assert [call.args[0].full_url for call in opener.call_args_list] == (
        [url] if web_status == 404 else [url] * 3 + [api]
    )
    assert sleep.call_count == (0 if web_status == 404 else 2)
    assert f"broken external link: {url} (status 404)" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("url", "failure_url", "status", "token"),
    [
        ("https://github.com/topics/python", None, 503, "test-token"),
        ("https://github.com/python/cpython", None, 503, "test-token"),
        ("https://github.com/python/cpython/tree/main", None, 503, "test-token"),
        ("https://github.com/python/cpython/blob/main/LICENSE", None, 429, "test-token"),
        ("https://github.com/python/cpython/blob/main/LICENSE", None, 503, ""),
        (
            "https://github.com/python/cpython/blob/main/LICENSE",
            "https://raw.githubusercontent.com/python/cpython/main/LICENSE",
            503,
            "test-token",
        ),
        ("https://github.com.example/python/cpython/blob/main/LICENSE", None, 503, "test-token"),
    ],
)
def test_github_fallback_is_limited_to_eligible_503s(monkeypatch, url, failure_url, status, token):
    monkeypatch.setenv("DOC_LINKS_GITHUB_TOKEN", token)
    with (
        patch.object(
            links, "urlopen", side_effect=_http_error(failure_url or url, status)
        ) as opener,
        patch.object(links.time, "sleep"),
    ):
        result = links.probe(url)
    assert result["ok"] is False
    assert result["status"] == status
    assert [call.args[0].full_url for call in opener.call_args_list] == [url] * 3


def test_rate_limit_on_every_attempt_is_not_tested_rather_than_passed(capsys):
    url = "https://example.invalid/page"
    with (
        patch.object(links, "urlopen", side_effect=_http_error(url, 429)) as opener,
        patch.object(links.time, "sleep"),
    ):
        result = links.probe(url, retries=2)
    assert opener.call_count == 3
    assert result["ok"] is False
    assert result["not_tested"] == "rate limited (HTTP 429) on all 3 attempts"

    broken = {"url": "https://example.invalid/gone", "status": 404, "ok": False, "moved": False}
    with (
        patch.object(links, "discovery", return_value=([url, broken["url"]], [])),
        patch.object(links, "check", return_value=[result, broken]),
    ):
        assert links.main(["--external"]) == 1
    out = capsys.readouterr().out
    assert f"NOT-TESTED: {url}: rate limited" in out
    assert f"broken external link: {url}" not in out
    assert "external links: 1 checked, 1 failed, 1 not tested" in out

    with (
        patch.object(links, "discovery", return_value=([url], [])),
        patch.object(links, "check", return_value=[result]),
    ):
        assert links.main(["--external"]) == 0


def test_community_documents_and_issue_templates_are_discovered(project):
    issue_dir = project / ".github" / "ISSUE_TEMPLATE"
    issue_dir.mkdir(parents=True)
    (project / "CONTRIBUTING.md").write_text("[contribute](https://example.com/contribute)")
    (issue_dir / "bug.md").write_text("[bug](https://example.com/bug)")
    assert "https://example.com/contribute" in links.urls(project)
    assert "https://example.com/bug" in links.urls(project)


def test_markdown_link_followed_by_colon_is_discovered_once(project):
    url = "https://www.conventionalcommits.org/"
    (project / "CONTRIBUTING.md").write_text(f"See [conventions]({url}): details.\n")
    assert links.urls(project) == [url]


def _redirect_server(status: int):
    import http.server
    import threading

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/versioned":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")
            else:
                self.send_response(status)
                self.send_header("Location", "/versioned")
                self.end_headers()

        def log_message(self, *args):
            pass

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@pytest.mark.parametrize("status, moved", [(307, False), (302, True), (301, True), (308, True)])
def test_probe_accepts_307_and_still_reports_other_redirects(status, moved):
    """developer.ui.com answers 307: the stable URL stays, so it is not reported as moved."""
    server = _redirect_server(status)
    try:
        url = f"http://127.0.0.1:{server.server_port}/stable"
        result = links.probe(url)
    finally:
        server.shutdown()
        server.server_close()
    assert result["ok"] is True and result["status"] == 200
    assert result["moved"] is moved
    assert result["destination"].endswith("/versioned")


# ---------------------------------------------------------------------------
# Retry-After is a peer instruction, including HTTP dates and large values.


@pytest.mark.parametrize("header, expected", [("120", 120), ("9999", 9999), ("bad", 1), ("inf", 1)])
def test_retry_after_is_honoured(header, expected):
    error = HTTPError("https://example.test", 429, "throttled", {"Retry-After": header}, None)
    with (
        patch.object(links, "urlopen", side_effect=error),
        patch.object(links.time, "sleep") as nap,
    ):
        result = links.probe("https://example.test", retries=1)
    nap.assert_called_once_with(expected)
    assert result["not_tested"]


def test_http_date_retry_after():
    error = HTTPError(
        "https://example.test", 503, "busy", {"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"}, None
    )
    with (
        patch.object(links, "urlopen", side_effect=error),
        patch.object(links.time, "time", return_value=1445412470),
        patch.object(links.time, "sleep") as nap,
    ):
        links.probe("https://example.test", retries=1)
    nap.assert_called_once_with(10)


def test_transient_403_is_retried_with_backoff_and_then_passes():
    url = "https://example.test/license"
    ok = _response(url)
    with (
        patch.object(links, "urlopen", side_effect=[_http_error(url, 403), ok]) as opener,
        patch.object(links.time, "sleep") as nap,
    ):
        result = links.probe(url, retries=2)
    assert result["ok"] is True and result["status"] == 200
    assert opener.call_count == 2
    nap.assert_called_once_with(1.0)


def test_repeated_403_still_fails_after_bounded_attempts(capsys):
    url = "https://example.test/blocked"
    with (
        patch.object(links, "urlopen", side_effect=_http_error(url, 403)) as opener,
        patch.object(links.time, "sleep") as nap,
    ):
        result = links.probe(url, retries=2)
    assert opener.call_count == 3
    assert [call.args[0] for call in nap.call_args_list] == [1.0, 2.0]
    assert result == {"url": url, "status": 403, "ok": False, "moved": False}
    assert "not_tested" not in result
    with (
        patch.object(links, "discovery", return_value=([url], [])),
        patch.object(links, "check", return_value=[result]),
    ):
        assert links.main(["--external"]) == 1
    assert f"broken external link: {url} (status 403)" in capsys.readouterr().out


@pytest.mark.parametrize("status", [401, 404, 410])
def test_other_client_errors_are_still_not_retried(status):
    url = "https://example.test/x"
    with (
        patch.object(links, "urlopen", side_effect=_http_error(url, status)) as opener,
        patch.object(links.time, "sleep") as nap,
    ):
        assert links.probe(url, retries=2)["status"] == status
    assert opener.call_count == 1
    nap.assert_not_called()


def test_permanent_error_is_not_retried():
    error = HTTPError("https://example.test", 404, "gone", {}, None)
    with (
        patch.object(links, "urlopen", side_effect=error) as request,
        patch.object(links.time, "sleep") as nap,
    ):
        assert links.probe("https://example.test")["status"] == 404
    assert request.call_count == 1
    nap.assert_not_called()


def test_future_record_does_not_select_undated_release_links(tmp_path, monkeypatch):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts/published-version.txt").write_text("0.7.3\n")
    (tmp_path / "pyproject.toml").write_text('[project]\nversion = "0.7.4"\n')
    (tmp_path / "CHANGELOG.md").write_text(
        "## [0.7.3]\n[future](https://example.invalid/future)\n\n"
        "## [0.7.2] - 2026-10-01\n"
        "[baseline](https://example.invalid/baseline)\n"
    )
    readme = tmp_path / "README.md"
    readme.write_text("# Project\n")
    monkeypatch.setattr(links, "public_reference_docs", lambda root: [readme])
    assert links.urls(tmp_path) == ["https://example.invalid/baseline"]
