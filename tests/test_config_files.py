"""A config file that exists but cannot be used must say so, never read as "no servers configured".

Found by hand-driving `servers` against hostile config files (argprobe finds no defects here, these
are not arguments): a `.mcp.json` with a typo read as an empty config, and `"args": "-y pkg"` was
split into characters, so the server started as `x - y   p k g`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from skillcourier.config import discover


@pytest.fixture(autouse=True)
def _home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("CODEX_HOME", raising=False)
    (tmp_path / "home").mkdir()


def test_missing_config_files_are_silent(tmp_path: Path) -> None:
    found = discover(tmp_path)
    assert found.endpoints == {} and found.skipped == []


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("{bad", "not valid JSON"),
        ("[]", "expected a JSON object, got list"),
        ('"x"', "expected a JSON object, got str"),
        ('{"mcpServers": [1]}', "'mcpServers' must be an object, got list"),
        ('{"mcpServers": "x"}', "'mcpServers' must be an object, got str"),
    ],
)
def test_unusable_mcp_json_is_reported(tmp_path: Path, text: str, reason: str) -> None:
    (tmp_path / ".mcp.json").write_text(text)
    found = discover(tmp_path)
    assert found.endpoints == {}
    assert len(found.skipped) == 1 and reason in found.skipped[0] and ".mcp.json" in found.skipped[0]


def test_unusable_user_and_codex_config_are_reported(tmp_path: Path) -> None:
    (tmp_path / "home" / ".claude.json").write_text("{oops")
    (tmp_path / "home" / ".codex").mkdir()
    (tmp_path / "home" / ".codex" / "config.toml").write_text("[mcp_servers\n")
    reasons = discover(tmp_path).skipped
    assert any(".claude.json" in r and "not valid JSON" in r for r in reasons)
    assert any("config.toml" in r and "not valid TOML" in r for r in reasons)


def test_unreadable_bytes_are_reported_not_crashed(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_bytes(b"\xff\xfe\x00{")
    found = discover(tmp_path)
    assert len(found.skipped) == 1 and ".mcp.json" in found.skipped[0]


@pytest.mark.parametrize(
    ("args", "reason"),
    [("-y pkg", "args must be a list, got str"), ({"a": 1}, "got dict"), ([["x"]], "is not a string"), ([None], "is not a string")],
)
def test_claude_args_must_be_a_list_of_strings(tmp_path: Path, args: Any, reason: str) -> None:
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"s": {"command": "x", "args": args}}}))
    found = discover(tmp_path)
    assert "s" not in found.endpoints
    assert len(found.skipped) == 1 and reason in found.skipped[0] and found.skipped[0].startswith("s (")


def test_codex_args_string_is_not_split_into_characters(tmp_path: Path) -> None:
    (tmp_path / "home" / ".codex").mkdir()
    (tmp_path / "home" / ".codex" / "config.toml").write_text('[mcp_servers.s]\ncommand = "x"\nargs = "-y pkg"\n')
    found = discover(tmp_path)
    assert "s" not in found.endpoints and "args must be a list" in found.skipped[0]


def test_good_args_still_work_and_numbers_are_stringified(tmp_path: Path) -> None:
    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"s": {"command": "x", "args": ["-y", "pkg", 3]}}}))
    found = discover(tmp_path)
    assert found.skipped == [] and found.endpoints["s"].args == ["-y", "pkg", "3"]


def test_the_unknown_label_error_says_why_a_server_was_not_usable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from skillcourier.cli import main

    (tmp_path / ".mcp.json").write_text(json.dumps({"mcpServers": {"s": {"command": "x", "args": "-y pkg"}}}))
    assert main(["ls", "s", "--cwd", str(tmp_path)]) == 2
    err = capsys.readouterr().err
    assert "no MCP server labelled 's'" in err and "args must be a list" in err
    assert main(["servers", "--no-probe", "--cwd", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "No usable MCP servers" in out and "skipped: s (" in out
