from __future__ import annotations

from collections import Counter
from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from dissect.database.sqlite3 import InvalidDatabase, SQLite3
from dissect.database.sqlite3.journal import Journal
from tests._util import absolute_path

if TYPE_CHECKING:
    from pathlib import Path

# The rows from before the transactions that are not finished, see tests/_tools/sqlite3/generate_journal.py
VALUES = [f"old {i}" for i in range(500)]


def _values(db: SQLite3) -> list[str]:
    return [row.value for row in db.table("test").rows()]


@pytest.mark.parametrize(
    "db_as_path",
    [pytest.param(True, id="db_as_path"), pytest.param(False, id="db_as_fh")],
)
@pytest.mark.parametrize("journal_as", ["lookup", "path", "fh"])
def test_sqlite_journal(crash_db: Path, crash_journal: Path, db_as_path: bool, journal_as: str) -> None:
    """Test that an unfinished transaction is rolled back, of which the journal has more than one segment."""
    with crash_db.open("rb") as fh, crash_journal.open("rb") as journal_fh:
        journal = {"lookup": True, "path": crash_journal, "fh": journal_fh}[journal_as]
        with SQLite3(crash_db if db_as_path else fh, journal=journal) as db:
            assert _values(db) == VALUES

        # Only a journal that was opened using a path is closed
        assert db.journal.fh.closed == (journal_as != "fh")


def test_sqlite_journal_default(crash_db: Path) -> None:
    """Test that a journal is not used by default, which makes the changes of an unfinished transaction visible."""
    with SQLite3(crash_db) as db:
        assert db.journal is None
        assert Counter(value.split()[0] for value in _values(db)) == {"new": 412, "old": 88}


def test_sqlite_journal_header() -> None:
    """Test that the header is rolled back as well, after a ``VACUUM`` that changed the page size."""
    path = absolute_path("_data/sqlite3/vacuum.sqlite")
    with SQLite3(path) as db:
        assert (db.page_size, db.page_count) == (4096, 4)

    with SQLite3(path, journal=True) as db:
        assert (db.page_size, db.page_count) == (512, 17)
        assert _values(db) == VALUES

    # If the system crashes while the first page is written, there may be no valid header left in the database
    fh = BytesIO(bytes(512) + path.read_bytes()[512:])
    with SQLite3(fh, journal=path.with_name("vacuum.sqlite-journal")) as db:
        assert _values(db) == VALUES


def test_sqlite_journal_no_page_size(crash_db: Path, crash_journal: Path) -> None:
    """Test a journal without a page size in its header, like those of versions before 3.5.8."""
    buf = bytearray(crash_journal.read_bytes())
    buf[24:28] = bytes(4)
    with SQLite3(crash_db, journal=BytesIO(buf)) as db:
        assert _values(db) == VALUES


def test_sqlite_journal_checksum(crash_journal: Path) -> None:
    """Test that pages are ignored from the first invalid checksum on, because those were not completely written."""
    buf = bytearray(crash_journal.read_bytes())
    assert list(Journal(BytesIO(buf), 512).page_map) == [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14]

    # The checksum is at the end of the 520 bytes of every page, and the first page comes after a header of 512 bytes
    buf[512 + 2 * 520 - 1] ^= 0xFF
    assert list(Journal(BytesIO(buf), 512).page_map) == [3]


@pytest.mark.parametrize("journal_mode", ["truncate", "persist"])
def test_sqlite_journal_finished(crash_db: Path, crash_journal: Path, journal_mode: str) -> None:
    """Test that nothing is rolled back if the journal is emptied or its header is cleared."""
    buf = b"" if journal_mode == "truncate" else bytes(28) + crash_journal.read_bytes()[28:]
    with SQLite3(crash_db) as db, SQLite3(crash_db, journal=BytesIO(buf)) as db_with_journal:
        assert _values(db_with_journal) == _values(db)


@pytest.mark.parametrize(
    ("offset", "value", "match"),
    [
        pytest.param(4, 0x20A163D6, "Invalid journal header magic", id="magic"),
        pytest.param(20, 0, "Invalid sector or page size in journal header", id="sector-size"),
        pytest.param(24, 1000, "Invalid sector or page size in journal header", id="page-size"),
    ],
)
def test_sqlite_journal_invalid(crash_db: Path, crash_journal: Path, offset: int, value: int, match: str) -> None:
    """Test that a journal with an invalid header is recognised."""
    buf = bytearray(crash_journal.read_bytes())
    buf[offset : offset + 4] = value.to_bytes(4, "big")
    with pytest.raises(InvalidDatabase, match=match):
        SQLite3(crash_db, journal=BytesIO(buf))
