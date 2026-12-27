"""Tests for discover.py — registry discovery and exclusions."""

from __future__ import annotations

from pathlib import Path

from agentscrub.discover import ScanTarget, discover


class TestScanTargetExclusions:
    def test_excluded_by_dir(self) -> None:
        t = ScanTarget(
            path=Path("/x"),
            tool="claude",
            display="Claude",
            exclude_dirs=frozenset({"telemetry"}),
        )
        assert t.excluded_by_dir(Path("/x/projects/telemetry/events.json"))
        assert not t.excluded_by_dir(Path("/x/projects/demo/session.jsonl"))

    def test_excluded_by_name(self) -> None:
        t = ScanTarget(
            path=Path("/x"),
            tool="claude",
            display="Claude",
            exclude_files=frozenset({".credentials.json"}),
        )
        assert t.excluded_by_name(Path("/x/.credentials.json"))
        assert not t.excluded_by_name(Path("/x/session.jsonl"))


class TestDiscover:
    def test_finds_existing_claude_dir(self, fake_home: Path, claude_tree: Path) -> None:
        targets = discover()
        tools = {t.tool for t in targets}
        assert "claude" in tools
        assert any(t.path == claude_tree for t in targets)

    def test_extra_custom_path(self, fake_home: Path, tmp_path: Path) -> None:
        custom = tmp_path / "my-tool"
        custom.mkdir()
        (custom / "log.txt").write_text("x")
        targets = discover(extra=[custom])
        custom_targets = [t for t in targets if t.tool == "custom"]
        assert len(custom_targets) == 1
        assert custom_targets[0].path.resolve() == custom.resolve()

    def test_skips_missing_dirs(self, fake_home: Path) -> None:
        # No agent dirs besides what we didn't create
        targets = discover()
        assert all(t.path.exists() for t in targets)

    def test_first_existing_dir_per_tool(self, fake_home: Path) -> None:
        """Only one windsurf-style path should match when multiple exist."""
        w1 = fake_home / ".windsurf"
        w2 = fake_home / ".codeium" / "windsurf"
        w1.mkdir(parents=True)
        (w1 / "sessions").mkdir()
        w2.mkdir(parents=True)
        (w2 / "sessions").mkdir()
        targets = discover()
        windsurf = [t for t in targets if t.tool == "windsurf"]
        assert len(windsurf) <= 1

    def test_finds_existing_antigravity_dirs(self, fake_home: Path) -> None:
        ag_dir = fake_home / ".antigravity"
        ag_dir.mkdir(parents=True)
        (ag_dir / "session.json").write_text("{}")

        ag_app_dir = fake_home / ".config" / "Antigravity" / "User" / "workspaceStorage"
        ag_app_dir.mkdir(parents=True)
        (ag_app_dir / "workspace1").mkdir()

        targets = discover()
        tools = {t.tool for t in targets}
        assert "antigravity" in tools
        assert "antigravity-app" in tools

    def test_pi_history_dirs_are_scoped_targets(self, fake_home: Path) -> None:
        root = fake_home / ".pi" / "agent"
        for folder in (
            "sessions",
            "swarm",
            "claude-bridge/sessions",
            "server",
            "managed-runtime/releases/1",
            "npm/node_modules/pkg",
            "bin",
            "mcp-oauth",
        ):
            (root / folder).mkdir(parents=True)
        (root / "sessions" / "s.jsonl").write_text("{}")
        (root / "swarm" / "board.jsonl").write_text("{}")
        (root / "claude-bridge" / "sessions" / "s.json").write_text("{}")
        (root / "server" / "daemon.log").write_text("log")
        (root / "managed-runtime" / "releases" / "1" / "app.js").write_text("x")
        (root / "npm" / "node_modules" / "pkg" / "index.js").write_text("x")
        (root / "bin" / "pi").write_text("x")
        (root / "mcp-oauth" / "token.json").write_text("{}")
        (root / "auth.json").write_text("{}")
        (root / "models.json").write_text("{}")

        targets = [t for t in discover() if t.tool == "pi"]
        assert {t.path.relative_to(root).as_posix() for t in targets} == {
            "sessions",
            "swarm",
            "claude-bridge/sessions",
            "server",
        }
        files = {p.relative_to(root).as_posix() for target in targets for p in target.iter_files()}
        assert files == {
            "sessions/s.jsonl",
            "swarm/board.jsonl",
            "claude-bridge/sessions/s.json",
            "server/daemon.log",
        }
