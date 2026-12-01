"""Bad numeric and path arguments must be one-line argument errors (exit 2) before any work starts.

Found by probing the CLI with awkward values: a negative ``--timeout`` crashed with a traceback in
the reader thread, ``--timeout nan`` never timed out, an out-of-range ``--port``/``--http`` crashed
in ``bind()``, ``--wait -5`` printed "no browser callback within -5s" and ``--header ':x'`` was
accepted with an empty header name.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from conftest import Result, Served
from skillcourier.cli import main


@pytest.fixture
def run(project: Path, capsys: pytest.CaptureFixture[str]):  # type: ignore[no-untyped-def]
    """Like conftest's ``run`` but passes argv untouched (no appended --timeout/--cwd) and maps argparse's exit."""

    def _run(*argv: str) -> Result:
        capsys.readouterr()
        try:
            rc = main(list(argv))
        except SystemExit as e:
            rc = int(e.code or 0)
        cap = capsys.readouterr()
        return Result(rc, cap.out, cap.err)

    return _run


@pytest.mark.parametrize("bad", ["0", "-1", "nan", "inf", "-inf", "abc"])
def test_timeout_must_be_a_positive_finite_number(run: Any, served: Served, bad: str) -> None:
    r = run("ls", served.url, "--timeout", bad)
    assert r.rc == 2
    assert "--timeout" in r.err and "Traceback" not in r.err


@pytest.mark.parametrize("bad", ["0", "-5", "nan", "inf"])
def test_login_wait_must_be_a_positive_finite_number(run: Any, served: Served, bad: str) -> None:
    r = run("auth", "login", served.url, "--wait", bad)
    assert r.rc == 2
    assert "--wait" in r.err and "Traceback" not in r.err


@pytest.mark.parametrize("bad", ["-1", "65536", "70000", "x"])
def test_ports_must_be_in_range(run: Any, served: Served, skills_dir: Path, bad: str) -> None:
    for argv, flag in ((("auth", "login", served.url, "--port", bad), "--port"), (("dev-server", str(skills_dir), "--http", bad), "--http")):
        r = run(*argv)
        assert r.rc == 2, argv
        assert flag in r.err and "Traceback" not in r.err


def test_port_zero_still_means_any_free_port(run: Any, served: Served) -> None:
    r = run("auth", "login", served.url, "--port", "0", "--timeout", "10")
    assert r.rc != 2  # parsed fine; it answers without a login challenge instead


def test_diff_lines_cannot_be_negative(run: Any) -> None:
    r = run("sync", "--diff-lines", "-1")
    assert r.rc == 2
    assert "--diff-lines" in r.err


def test_header_needs_a_name(run: Any, served: Served) -> None:
    for bad in (":x", "  : x", "nocolon"):
        r = run("ls", served.url, "--header", bad, "--timeout", "10")
        assert r.rc == 2, bad
        assert "--header expects 'Name: value'" in r.err


def test_cwd_must_be_a_directory(run: Any, served: Served, tmp_path: Path) -> None:
    r = run("ls", served.url, "--cwd", str(tmp_path / "nope"))
    assert r.rc == 2
    assert "--cwd" in r.err and "not a directory" in r.err
