from __future__ import annotations

from io import BytesIO
from pathlib import Path
from unittest.mock import patch

import pytest

from dissect.database.sqlite2 import InvalidDatabase, InvalidPageNumber, SQLite2
from tests._util import absolute_path


@pytest.mark.parametrize("journal_as", ["lookup", "path", "fh"])
@pytest.mark.parametrize(("name", "schema_cookie"), [("little-crash.db", 244), ("big-crash.db", 24)])
def test_sqlite2_journal(name: str, schema_cookie: int, journal_as: str) -> None:
    """Test that an unfinished transaction is rolled back, in databases of both byte orders."""
    path = absolute_path(f"_data/sqlite2/{name}")
    journal_path = absolute_path(f"_data/sqlite2/{name}-journal")
    with journal_path.open("rb") as journal_fh:
        journal = {"lookup": True, "path": journal_path, "fh": journal_fh}[journal_as]
        with SQLite2(path, journal=journal) as db:
            assert db.header.aMeta[0] == schema_cookie
            assert [table.name for table in db.tables()] == ["test"]
            assert [row.value for row in db.table("test").rows()] == [f"old {i}" for i in range(1, 11)]

            # The transaction added this page
            with pytest.raises(InvalidPageNumber, match="Page number exceeds boundaries"):
                db.raw_page(4)


def test_sqlite2_journal_default() -> None:
    """Test that a journal is not used by default, which makes the changes of an unfinished transaction visible."""
    with SQLite2(absolute_path("_data/sqlite2/little-crash.db")) as db:
        assert db.journal is None
        assert [table.name for table in db.tables()] == ["test", "other"]
        assert [row.value for row in db.table("test").rows()] == [f"new {i}" for i in range(1, 11)]


def test_sqlite2_journal_header() -> None:
    """Test that the header does not have to be valid if it is rolled back, because a crash can damage it."""
    path = absolute_path("_data/sqlite2/little-crash.db")
    fh = BytesIO(bytes(1024) + path.read_bytes()[1024:])
    with SQLite2(fh, journal=path.with_name("little-crash.db-journal")) as db:
        assert db.header.aMeta[0] == 244


def test_sqlite2_journal_invalid() -> None:
    """Test that the journal of another version raises the exception of SQLite2, and that both files are closed."""
    fh = BytesIO(absolute_path("_data/sqlite2/little-crash.db").read_bytes())
    journal_fh = BytesIO(absolute_path("_data/sqlite3/crash.sqlite-journal").read_bytes())
    with (
        patch.object(Path, "open", side_effect=[fh, journal_fh]),
        pytest.raises(InvalidDatabase, match="Invalid journal header magic"),
    ):
        SQLite2(Path("crash.db"), journal=Path("crash.db-journal"))

    assert fh.closed
    assert journal_fh.closed
