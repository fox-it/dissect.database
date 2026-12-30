"""Create databases with a transaction that was not finished, by copying the files before SQLite finishes it.

Usage: generate_journal.py OUTPUT_DIRECTORY
"""

from __future__ import annotations

import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path


def create_database(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("PRAGMA page_size = 512")
    conn.execute("CREATE TABLE test (id INTEGER PRIMARY KEY, value TEXT)")
    conn.execute("BEGIN")
    conn.executemany("INSERT INTO test (value) VALUES (?)", [(f"old {i}",) for i in range(500)])
    conn.execute("COMMIT")
    return conn


def interrupt_update(path: Path, destination: Path) -> None:
    """Copy the files in the middle of a transaction."""
    conn = create_database(path)

    # Changes that do not fit in the cache are written to the database during the transaction. With a cache this small
    # that happens multiple times, and the journal has a separate segment for each of them.
    conn.execute("PRAGMA cache_size = 5")
    conn.execute("BEGIN")
    conn.execute("UPDATE test SET value = replace(value, 'old', 'new')")

    shutil.copy(path, destination)
    shutil.copy(f"{path}-journal", destination)
    conn.close()


def interrupt_vacuum(path: Path, destination: Path) -> None:
    """Copy the files at the end of a transaction, when only the journal still has to be deleted."""
    conn = create_database(path)

    # The transaction ends by deleting the journal, but a second link keeps the contents. To make that link before the
    # transaction starts, there has to be a journal already, which SQLite uses again.
    conn.execute("PRAGMA journal_mode = PERSIST")
    conn.execute("PRAGMA user_version = 1")
    conn.close()
    journal = path.with_name(f"{path.name}-link")
    journal.hardlink_to(f"{path}-journal")

    # Without synchronisation, the journal does not have the number of pages in its header
    conn = sqlite3.connect(path, isolation_level=None)
    conn.execute("PRAGMA synchronous = OFF")
    conn.execute("PRAGMA page_size = 4096")
    conn.execute("VACUUM")
    conn.close()

    shutil.copy(path, destination)
    shutil.copy(journal, destination / f"{path.name}-journal")


if __name__ == "__main__":
    output = Path(sys.argv[1])
    with tempfile.TemporaryDirectory() as tmp:
        interrupt_update(Path(tmp) / "crash.sqlite", output)
        interrupt_vacuum(Path(tmp) / "vacuum.sqlite", output)
