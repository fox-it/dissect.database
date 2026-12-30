from __future__ import annotations

from io import BytesIO
from typing import TYPE_CHECKING, Any, BinaryIO

import pytest

from dissect.database.sqlite3 import InvalidDatabase, sqlite3
from tests._util import absolute_path

if TYPE_CHECKING:
    from pathlib import Path


@pytest.mark.parametrize(
    ("open_as_path"),
    [pytest.param(True, id="as_path"), pytest.param(False, id="as_fh")],
)
def test_sqlite(sqlite_db: Path, open_as_path: bool) -> None:
    db = sqlite3.SQLite3(sqlite_db if open_as_path else sqlite_db.open("rb"), validate_checksums=False)
    _assert_sqlite_db(db)
    db.close()

    with sqlite3.SQLite3(sqlite_db if open_as_path else sqlite_db.open("rb"), validate_checksums=False) as db:
        _assert_sqlite_db(db)


def _assert_sqlite_db(db: sqlite3.SQLite3) -> None:
    assert db.header.magic == sqlite3.SQLITE3_HEADER_MAGIC

    tables = list(db.tables())
    assert len(tables) == 2

    table = tables[0]
    assert table.name == "test"
    assert table.page == 2
    assert [column.name for column in table.columns] == ["id", "name", "value"]
    assert table.primary_key == "id"
    assert db.table("test").__dict__ == table.__dict__

    rows = list(table.rows())
    assert len(rows) == 10
    assert rows[0].id == 1
    assert rows[0].name == "testing"
    assert rows[0].value == 1337
    assert rows[1].id == 2
    assert rows[1].name == "omg"
    assert rows[1].value == 7331
    assert rows[2].id == 3
    assert rows[2].name == "A" * 4100
    assert rows[2].value == 4100
    assert rows[3].id == 4
    assert rows[3].name == "B" * 4100
    assert rows[3].value == 4100
    assert rows[4].id == 5
    assert rows[4].name == "negative"
    assert rows[4].value == -11644473429
    assert rows[5].id == 6
    assert rows[5].name == "after checkpoint"
    assert rows[5].value == 42
    assert rows[6].id == 8
    assert rows[6].name == "after checkpoint"
    assert rows[6].value == 44
    assert rows[7].id == 9
    assert rows[7].name == "wow"
    assert rows[7].value == 1234
    assert rows[8].id == 10
    assert rows[8].name == "second checkpoint"
    assert rows[8].value == 100
    assert rows[9].id == 11
    assert rows[9].name == "second checkpoint"
    assert rows[9].value == 101

    assert len(rows) == len(list(table))
    assert table.row(0).__dict__ == rows[0].__dict__
    assert list(rows[0]) == [("id", 1), ("name", "testing"), ("value", 1337)]

    db.close()


@pytest.mark.parametrize(
    ("input", "encoding", "expected_output"),
    [
        (b"\x04\x00\x1b\x02testing\x059", "utf-8", ([0, 27, 2], [None, "testing", 1337])),
        (b"\x02\x65\x80\x81\x82\x83", "utf-8", ([101], [b"\x80\x81\x82\x83"])),
    ],
)
def test_sqlite_read_record(input: bytes, encoding: str, expected_output: tuple[list[int], list[Any]]) -> None:
    assert sqlite3.read_record(BytesIO(input), encoding) == expected_output


def test_empty(empty_db: BinaryIO) -> None:
    s = sqlite3.SQLite3(empty_db)

    assert s.encoding == "utf-8"
    assert len(list(s.tables())) == 0


def test_sqlite_invalid() -> None:
    """Test that a database of another version is recognised."""
    with pytest.raises(InvalidDatabase, match="Invalid header magic"):
        sqlite3.SQLite3(absolute_path("_data/sqlite2/little.db"))


def test_cell_overflow_reserved_page_size_regression() -> None:
    """Test if we handle databases with reserve_bytes greater than 0 correctly.

    This test case emulates a database with a page size of 4kb and with reserve_bytes set to 32.
    We then commit a row to a dummy table with a value of 8kb, forcing a cell overflow to a new page.

    Test data generated using:

        $ sqlite3 example.db
        SQLite version 3.45.1 2024-01-30 16:01:20
        Enter ".help" for usage hints.
        sqlite> .filectrl reserve_bytes 32
        32
        sqlite> VACUUM;
        sqlite> CREATE TABLE foo ("id" INTEGER PRIMARY KEY AUTOINCREMENT, "text" TEXT NOT NULL);
        sqlite> .quit

        $ python
        >>> import sqlite3
        >>> con = sqlite3.connect("example.db")
        ... cur = con.cursor()
        >>> cur.execute("INSERT INTO foo VALUES (1, ?)", ("A" * 8192,))
        >>> con.commit()
        ... con.close()
    """
    db = sqlite3.SQLite3(absolute_path("_data/sqlite3/overflow.db"))
    assert db.header.reserved_size == 32
    assert db.header.page_size == 4096
    assert db.usable_page_size == db.header.page_size - db.header.reserved_size
    assert db.table("foo").row(0).text == "A" * 8192
