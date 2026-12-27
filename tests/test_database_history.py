"""SQLite safety requirements: preserve sign-ins, preview before edits and restore history."""

import argparse
import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path

import pytest

from agentscrub import backup, cli, discover, redact, secrets
from agentscrub import history as db_history


@pytest.fixture
def history(agentscrub_paths, monkeypatch, sample_secret):
    root = Path.home() / ".local/share/opencode"
    root.mkdir(parents=True)
    db = root / "opencode.db"
    monkeypatch.setattr(cli, "LOG_DIR", agentscrub_paths / "logs")
    monkeypatch.setattr(cli, "WORKERS", 1)
    monkeypatch.setattr(cli, "RICH", False)
    monkeypatch.setattr(secrets, "tools_status", lambda: [("gitleaks", db, True)])
    staged = []

    def detect(directory):
        data = b"".join(p.read_bytes() for p in directory.iterdir())
        staged.append(data)
        return {sample_secret: "github-pat"} if sample_secret.encode() in data else {}

    monkeypatch.setattr(secrets, "_gitleaks", detect)
    monkeypatch.setattr(secrets, "_titus", lambda d: {})
    monkeypatch.setattr(secrets, "_trufflehog", lambda d: {})
    with closing(sqlite3.connect(db)) as writer:
        writer.execute("PRAGMA journal_mode=WAL")
        writer.execute("CREATE TABLE session_part(id INTEGER PRIMARY KEY, data TEXT)")
        writer.execute("INSERT INTO session_part(data) VALUES (?)", (sample_secret,))
        writer.commit()
        yield db, writer, staged


def invoke(command):
    return cli.cmd_scan_or_run(command, argparse.Namespace(only=["opencode"]))


def images(db):
    return {p.name: p.read_bytes() for p in db.parent.glob(db.name + "*")}


def test_shared_value_preserves_live_auth(history, sample_secret):
    db, writer, _ = history
    writer.execute("CREATE TABLE Credential(value TEXT)")
    writer.execute("INSERT INTO Credential VALUES (?)", (sample_secret,))
    writer.commit()
    targets = discover.discover()
    for preview in (True, False):
        total, results = redact.redact_sqlite({sample_secret}, targets, preview)
        assert total == 1 and "action=report_only" in (results[0][2] or "")
    assert writer.execute("SELECT value FROM Credential").fetchone()[0] == sample_secret
    assert writer.execute("SELECT data FROM session_part").fetchone()[0] == "[REDACTED]"
    assert redact.is_managed_credential_file(db.parent / "account.json")


def test_generic_rule_reports_only(sample_secret):
    allowed, _ = redact.partition_secrets_by_precision(
        {sample_secret}, {sample_secret: "generic-api-key"}
    )
    assert not allowed


def test_db_only_scan_and_confirmation(history, sample_secret, capsys, monkeypatch):
    db, writer, staged = history
    writer.execute("CREATE TABLE credential(value TEXT)")
    writer.execute("INSERT INTO credential VALUES ('private sign-in')")
    writer.commit()
    before = images(db)
    assert not invoke("scan")
    audit = next(cli.LOG_DIR.glob("scan-*.txt")).read_text()
    for text in (capsys.readouterr().out, audit):
        assert "Databases\n=========" in text
        assert "Database findings: 1" in text and "action=report_only" in text
        assert "session_part.data" in text and sample_secret not in text
        assert hashlib.sha256(sample_secret.encode()).hexdigest()[:8] in text
    assert staged and all(b"private sign-in" not in chunk for chunk in staged)

    def decline(prompt):
        assert "About to redact 1 secret across 1 file" in capsys.readouterr().out
        return "n"

    monkeypatch.setattr("builtins.input", decline)
    invoke("run")
    assert images(db) == before


def test_clean_detector_cache_invalidates_on_wal_commit(history, capsys, sample_secret):
    _, writer, staged = history
    writer.execute("UPDATE session_part SET data='hello'")
    writer.commit()
    invoke("scan")
    assert staged
    staged.clear()
    invoke("scan")
    assert not staged
    capsys.readouterr()
    writer.execute("UPDATE session_part SET data=?", (sample_secret,))
    writer.commit()
    invoke("scan")
    assert "Database findings: 1" in capsys.readouterr().out


def test_wal_cleanup_and_encrypted_rollback(history, sample_secret, monkeypatch):
    db, writer, _ = history
    assert any(sample_secret.encode() in data for data in images(db).values())
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert invoke("run") == 0
    assert all(sample_secret.encode() not in data for data in images(db).values())
    writer.close()
    (point,) = backup.list_backups(discover.discover())
    assert point.encrypted and sample_secret.encode() not in point.path.read_bytes()
    assert backup.rollback(point)[0]
    with closing(sqlite3.connect(db)) as restored:
        assert restored.execute("SELECT data FROM session_part").fetchone()[0] == sample_secret


def test_busy_reader_reports_committed_edits(history, sample_secret, monkeypatch):
    db, reader, _ = history
    monkeypatch.setattr(redact, "_BUSY_MS", 10, raising=False)
    reader.execute("BEGIN")
    reader.execute("SELECT * FROM session_part").fetchall()
    count, results = redact.redact_sqlite({sample_secret}, discover.discover(), False)
    assert count == 1 and "cleanup incomplete" in (results[0][2] or "")
    reader.rollback()
    assert reader.execute("SELECT data FROM session_part").fetchone()[0] == "[REDACTED]"


def test_closed_wal_reopens_without_stale_sidecars(history, monkeypatch):
    db, writer, _ = history
    writer.close()
    assert len(images(db)) == 1
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert invoke("run") == 0
    with closing(sqlite3.connect(db)) as con:
        assert con.execute("SELECT data FROM session_part").fetchone()[0] == "[REDACTED]"


def test_detector_error_is_private_and_not_cached(history, monkeypatch, capsys, sample_secret):
    db, _, _ = history
    before = images(db)

    def fail(directory):
        raise RuntimeError(sample_secret)

    with monkeypatch.context() as patch:
        patch.setattr(secrets, "_gitleaks", fail)
        assert invoke("scan") == 1
    audit = next(cli.LOG_DIR.glob("scan-*.txt")).read_text()
    assert sample_secret not in capsys.readouterr().out + audit
    assert "database scan incomplete" in audit and before == images(db)
    invoke("scan")
    assert "Database findings: 1" in capsys.readouterr().out


def test_compaction_preserves_sparse_rowids(history, sample_secret):
    _, writer, _ = history
    writer.execute("CREATE TABLE message(body TEXT)")
    writer.execute("INSERT INTO message(rowid,body) VALUES(42,'retained')")
    writer.commit()
    count, results = redact.redact_sqlite({sample_secret}, discover.discover(), False)
    assert count == 1
    assert writer.execute("SELECT rowid FROM message").fetchone()[0] == 42
    assert "cleanup incomplete" in results[0][2]


def test_protected_only_cache_retains_notice(history, capsys, sample_secret):
    _, writer, staged = history
    writer.execute("UPDATE session_part SET data='hello'")
    writer.execute("CREATE TABLE credential(value TEXT)")
    writer.execute("INSERT INTO credential VALUES (?)", (sample_secret,))
    writer.commit()
    invoke("scan")
    staged.clear()
    capsys.readouterr()
    invoke("scan")
    text = capsys.readouterr().out
    assert not staged and "action=report_only" in text and "Database findings: 0" in text


def test_database_outcome_counts_files(history, capsys, monkeypatch):
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert invoke("run") == 0
    assert "1 secret removed from 1 file (1 replacement)" in capsys.readouterr().out
    assert "Files changed:       1" in next(cli.LOG_DIR.glob("scan-*.txt")).read_text()


def test_account_preserved_while_transcript_is_cleaned(history, sample_secret, monkeypatch):
    """An OpenCode sign-in can share a detected value with the logs being cleaned."""
    import json

    db, _, _ = history
    account = db.parent / "account.json"
    original = json.dumps({"accounts": {"test": {"credential": {"key": sample_secret}}}}).encode()
    account.write_bytes(original)
    account.chmod(0o600)
    transcript = db.parent / "session.jsonl"
    transcript.write_text(json.dumps({"text": sample_secret}) + "\n")
    assert not invoke("scan")
    audit = next(cli.LOG_DIR.glob("scan-*.txt")).read_text()
    assert "action=report_only" in audit.split("account.json\n", 1)[1].splitlines()[0]
    assert sample_secret not in audit
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert invoke("run") == 0
    assert account.read_bytes() == original
    assert json.loads(transcript.read_text()) == {"text": "[REDACTED]"}


def test_clean_and_cached_scans_keep_notices_without_empty_audits(history, capsys):
    """Clean database previews must not force file mapping or empty reports."""
    _, writer, _ = history
    writer.execute("UPDATE session_part SET data='ordinary message'")
    writer.execute("CREATE TABLE credential(value TEXT)")
    writer.commit()
    for expected in ("Clean —", "Nothing new:"):
        assert not invoke("scan")
        output = capsys.readouterr().out
        assert expected in output and "action=report_only" in output
        assert "Phase 2" not in output and not list(cli.LOG_DIR.glob("scan-*.txt"))


def test_unrelated_db_extension_does_not_hide_corrupt_sqlite(history, capsys, sample_secret):
    """Ignore thumbnail caches, but fail closed on a broken SQLite database."""
    db, _, _ = history
    thumbs = db.parent / "Thumbs.db"
    data = bytes.fromhex("d0cf11e0a1b11ae1") + bytes(504)
    thumbs.write_bytes(data)
    assert not invoke("scan")
    assert "Databases checked: 1" in capsys.readouterr().out
    stats = {}
    redact.redact_sqlite(
        {sample_secret}, discover.discover(), False, only_paths={thumbs}, stats=stats
    )
    assert stats["checked"] == stats["errors"] == 0 and thumbs.read_bytes() == data
    (db.parent / "damaged.db").write_bytes(b"SQLite format 3\0" + bytes(4096))
    assert invoke("scan") == 1
    assert "damaged.db: database scan incomplete" in capsys.readouterr().out


def test_compact_sparse_text_primary_key_after_deletion(history, monkeypatch, capsys):
    """The chosen policy lets OpenCode compact after deleting a keyed message."""
    _, writer, _ = history
    writer.execute("CREATE TABLE message(id TEXT PRIMARY KEY, body TEXT)")
    writer.execute("INSERT INTO message VALUES ('a','first'),('b',zeroblob(65536)),('c','last')")
    writer.execute("DELETE FROM message WHERE id='b'")
    writer.commit()
    assert writer.execute("PRAGMA freelist_count").fetchone()[0] > 0
    monkeypatch.setattr("builtins.input", lambda prompt: "y")
    assert invoke("run") == 0
    assert "1 secret removed" in capsys.readouterr().out
    assert writer.execute("PRAGMA freelist_count").fetchone()[0] == 0
    assert writer.execute("SELECT id, body FROM message ORDER BY id").fetchall() == [
        ("a", "first"),
        ("c", "last"),
    ]


@pytest.mark.parametrize("reference", ["trigger", "virtual"])
def test_compaction_guards_referenced_keyed_rowids(history, reference, sample_secret):
    """A trigger or virtual index may rely on rowids even with a declared key."""
    _, writer, _ = history
    writer.execute('CREATE TABLE "chat messages"(id TEXT PRIMARY KEY, body TEXT)')
    writer.execute('INSERT INTO "chat messages"(rowid,id,body) VALUES(42,?,?)', ("a", "retained"))
    if reference == "trigger":
        writer.execute(
            'CREATE TRIGGER lookup AFTER INSERT ON session_part BEGIN SELECT rowid FROM "CHAT MESSAGES"; END'
        )
    else:
        writer.execute("CREATE VIRTUAL TABLE search USING fts5(body, content='chat messages')")
    writer.commit()
    count, results = redact.redact_sqlite({sample_secret}, discover.discover(), False)
    assert count == 1 and "preserving rowids" in (results[0][2] or "")
    assert writer.execute('SELECT rowid FROM "chat messages"').fetchone()[0] == 42


def make_codex_state(path: Path, protected_value: str, other_value: str | None = None) -> Path:
    db = path / ".codex-global-state.sqlite"
    with closing(sqlite3.connect(db)) as con:
        con.execute("CREATE TABLE settings(scope TEXT, key TEXT, value TEXT)")
        con.execute(
            "INSERT INTO settings VALUES('user', 'electron-mac-push-deregistration-token', ?)",
            (protected_value,),
        )
        if other_value is not None:
            con.execute(
                "INSERT INTO settings VALUES('user', 'prompt-history', ?)",
                (other_value,),
            )
        con.commit()
    return db


def test_codex_push_token_row_is_not_rewritten(tmp_path, sample_secret):
    protected = json.dumps({"kind": "workspace", "token": sample_secret})
    db = make_codex_state(tmp_path, protected, f"text {sample_secret}")
    target = discover.ScanTarget(tmp_path, "codex", "Codex")

    total, _ = redact.redact_sqlite({sample_secret}, [target], False, use_cache=False)

    assert total == 1  # only prompt-history; the push-token row is app state
    with closing(sqlite3.connect(db)) as con:
        assert (
            con.execute(
                "SELECT value FROM settings WHERE key='electron-mac-push-deregistration-token'"
            ).fetchone()[0]
            == protected
        )
        assert (
            con.execute("SELECT value FROM settings WHERE key='prompt-history'").fetchone()[0]
            == "text [REDACTED]"
        )


def test_codex_push_token_is_not_detected_as_a_database_finding(
    tmp_path, monkeypatch, sample_secret
):
    protected = json.dumps({"kind": "workspace", "token": sample_secret})
    db = make_codex_state(tmp_path, protected)

    def detect(directory):
        data = b"".join(p.read_bytes() for p in directory.iterdir())
        return {sample_secret: "jwt"} if sample_secret.encode() in data else {}

    monkeypatch.setattr(secrets, "_gitleaks", detect)
    monkeypatch.setattr(secrets, "_titus", lambda d: {})
    monkeypatch.setattr(secrets, "_trufflehog", lambda d: {})
    target = discover.ScanTarget(tmp_path, "codex", "Codex")

    result = db_history.preview([target], {})
    assert result.paths == [db]
    assert result.findings == {}
    assert any(
        "electron-mac-push-deregistration-token" in line and "report_only" in line
        for line in result.lines
    )

    # The same value in a real history row is still detected and redactable.
    with closing(sqlite3.connect(db)) as con:
        con.execute(
            "INSERT INTO settings VALUES('user', 'prompt-history', ?)",
            (f"text {sample_secret}",),
        )
        con.commit()
    result = db_history.preview([target], {})
    assert [f["_secret"] for f in result.findings[db]] == [sample_secret]
    assert result.findings[db][0]["hits"] == 1
