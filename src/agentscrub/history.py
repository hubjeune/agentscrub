"""Read-only detection and preview for SQLite history."""

from __future__ import annotations

import hashlib
import sqlite3
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from . import cache, redact, secrets
from .discover import ScanTarget

# A successful detector pass is distinct from checking individual known
# values. This marker lives only in the hash cache, never in the match set.
_COMPLETE = "\0sqlite-detectors-v1"
_HAS_AUTH = "\0sqlite-protected-credential"


@dataclass
class Preview:
    paths: list[Path] = field(default_factory=list)
    states: dict[Path, str] = field(default_factory=dict)
    findings: dict[Path, list[dict]] = field(default_factory=dict)
    lines: list[str] = field(default_factory=list)
    errors: int = 0
    cached: int = 0


def _cells(con: sqlite3.Connection, columns, db_path: Path | None = None):
    for table, column in columns:
        name = redact._sqlite_ident(column)
        table_sql = redact._sqlite_ident(table)
        query = f"SELECT {name} FROM {table_sql} WHERE typeof({name})='text'"
        params = []
        guard_cols = None
        for _value_col, key_col, keys in redact._sqlite_row_guards(db_path, table, [column]):
            if guard_cols is None:
                guard_cols = {
                    row[1] for row in con.execute(f"PRAGMA table_info({table_sql})")
                }
            if key_col not in guard_cols:
                continue
            marks = ", ".join("?" for _ in keys)
            query += f" AND {redact._sqlite_ident(key_col)} NOT IN ({marks})"
            params.extend(sorted(keys))
        for (value,) in con.execute(query, params):
            yield table, column, value


def _detect(con, columns, db_path: Path | None = None):
    detected = {}
    with tempfile.TemporaryDirectory(prefix="agentscrub_text_") as td:
        directory = Path(td)
        path = directory / "history.txt"
        batch = bytearray()

        def flush():
            nonlocal detected
            path.write_bytes(batch)
            batch.clear()
            detected = secrets.all_typed(
                {
                    "previous": detected,
                    "gitleaks": secrets._gitleaks(directory),
                    "trufflehog": secrets._trufflehog(directory),
                    "titus": secrets._titus(directory),
                }
            )

        overlap = min(secrets.RESUME_OVERLAP, secrets.CHUNK_BYTES // 2)
        for _, _, value in _cells(con, columns, db_path):
            data = value.encode() + b"\n"
            if batch and len(batch) + len(data) > secrets.CHUNK_BYTES:
                flush()
            start = 0
            while len(data) - start > secrets.CHUNK_BYTES:
                batch.extend(data[start : start + secrets.CHUNK_BYTES])
                flush()
                start += secrets.CHUNK_BYTES - overlap
            batch.extend(data[start:])
        if batch:
            flush()
    return detected


def _inspect(path, known, detect):
    with redact._open_sqlite(path, read_only=True) as con:
        columns = []
        lines = []
        for table, _ in redact._tables(con):
            if table.casefold() == "credential":
                lines.append(f"{path.name}: {redact._AUTH_NOTE}")
                continue
            cols, names = redact._columns(con, table)
            col_names = {row[1] for row in cols}
            table_sql = redact._sqlite_ident(table)
            for _value_col, key_col, keys in redact._sqlite_row_guards(path, table, names):
                if key_col not in col_names:
                    continue
                key_sql = redact._sqlite_ident(key_col)
                for key in sorted(keys):
                    present = con.execute(
                        f"SELECT 1 FROM {table_sql} WHERE {key_sql} = ? LIMIT 1", (key,)
                    ).fetchone()
                    if present:
                        lines.append(f"{path.name}: {key}: {redact._APP_STATE_NOTE}")
            columns.extend((table, name) for name in names)
        labels = secrets.all_typed(
            {"known": known, "database": _detect(con, columns, path) if detect else {}}
        )
        counts = Counter()
        locations = Counter()
        if labels:
            for table, column, value in _cells(con, columns, path):
                for token in labels:
                    if len(token) >= 8 and token in value:
                        hits = value.count(token)
                        counts[token] += hits
                        locations[table, column, token] += hits
    findings = []
    for token, hits in counts.items():
        label = redact._short_label(labels[token])
        digest = hashlib.sha256(token.encode()).hexdigest()
        findings.append(
            dict(
                type=label,
                hits=hits,
                proof=f"{label} · #{digest[:8]}",
                secret_hash=digest,
                _secret=token,
            )
        )
    for (table, column, token), hits in locations.items():
        digest = hashlib.sha256(token.encode()).hexdigest()
        location = f"{path.name}: {table}.{column}"
        for value in counts:
            location = location.replace(value, redact.REDACTED)
        unit = "hit" if hits == 1 else "hits"
        lines.append(f"{location} · {hits} {unit} · #{digest[:8]}")
    return findings, lines


def preview(targets: list[ScanTarget], known: dict[str, str], progress=None) -> Preview:
    result = Preview()
    paths = sorted(
        {
            path
            for target in targets
            for path in target.iter_files()
            if not target.excluded_by_name(path) and redact._sqlite_candidate(path)
        }
    )
    result.paths = paths
    for index, path in enumerate(paths, 1):
        state = cache.db_state(path)
        todo = cache.db_unchecked_secrets(path, {*known, _COMPLETE, _HAS_AUTH})
        cached_auth = _HAS_AUTH not in todo
        todo.discard(_HAS_AUTH)
        if not todo:
            if cached_auth:
                result.lines.append(f"{path.name}: {redact._AUTH_NOTE}")
            result.cached += 1
            continue
        if progress:
            progress(path, index, len(paths))
        try:
            findings, lines = _inspect(
                path, {s: known[s] for s in todo if s in known}, _COMPLETE in todo
            )
            if not state or state != cache.db_state(path):
                raise sqlite3.OperationalError("database changed during scan")
        except Exception:
            # Detector diagnostics and SQLite errors can contain row contents.
            result.errors += 1
            result.lines.append(f"{path.name}: database scan incomplete; close the agent and retry")
            continue
        result.lines.extend(lines)
        if findings:
            result.findings[path] = findings
            result.states[path] = state
        else:
            if lines:
                todo.add(_HAS_AUTH)
            cache.mark_db_checked(path, todo, state)
    unique = {f["secret_hash"] for rows in result.findings.values() for f in rows}
    if paths:
        result.lines[:0] = [
            "Databases",
            "=========",
            f"Databases checked: {len(paths) - result.errors} ({result.cached} cached)",
            f"Database findings: {len(unique)}",
        ]
    return result
