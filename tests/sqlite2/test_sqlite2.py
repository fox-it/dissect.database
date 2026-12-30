from __future__ import annotations

from io import BytesIO
from pathlib import Path
from unittest.mock import patch

import pytest

from dissect.database.sqlite2 import InvalidDatabase, InvalidPageNumber, InvalidSQL, SQLite2
from tests._util import absolute_path

# The first one is of x86 and ARM systems, and the second one of SPARC systems
DATABASES = ("little.db", "big.db")


@pytest.mark.parametrize("name", DATABASES)
def test_sqlite2(name: str) -> None:
    """Test that all types of values are read correctly, in databases of both byte orders."""
    with SQLite2(absolute_path(f"_data/sqlite2/{name}")) as db:
        assert [table.name for table in db.tables()] == [
            "types",
            "sizes",
            "many",
            "nothing",
            "pages",
            "characters",
            "keys",
            "wide",
        ]

        table = db.table("types")
        assert [column.name for column in table.columns] == ["id", "number", "text", "empty"]
        assert [(row.id, row.number, row.text, row.empty) for row in table.rows()] == [
            (-5, "1", "negative", None),
            (1, "-20", "one", ""),
            (2000000000, "3.5", "café", "x"),
        ]

        assert db.table("TYPES").name == "types"
        assert db.table("other") is None


@pytest.mark.parametrize("name", DATABASES)
def test_sqlite2_sizes(name: str) -> None:
    """Test rows that continue in other pages, and around the size where that starts."""
    with SQLite2(absolute_path(f"_data/sqlite2/{name}")) as db:
        rows = [(int(row.size), row.value) for row in db.table("sizes").rows()]

    assert len(rows) == 26
    assert rows[0] == (0, "")
    assert rows[-1][0] == 70000
    assert all(value == "x" * size for size, value in rows)


@pytest.mark.parametrize("name", DATABASES)
def test_sqlite2_pages(name: str) -> None:
    """Test values that end at and just after the end of a page, with different contents in every page."""
    # One, two and three full pages, the size of a page itself, and the sizes where the offsets get wider
    sizes = [229, 230, 231, 252, 253, 1023, 1024, 1025, 1247, 1248, 1249]
    sizes += [2047, 2048, 2049, 2267, 2268, 2269, 4096, 65530, 65531]
    text = " ".join(map(str, range(20000)))

    with SQLite2(absolute_path(f"_data/sqlite2/{name}")) as db:
        values = [row.value for row in db.table("pages").rows()]

    assert [len(value) for value in values] == sizes
    assert values == [text[:size] for size in sizes]


@pytest.mark.parametrize("name", DATABASES)
def test_sqlite2_pages_characters(name: str) -> None:
    """Test a value with a character of two bytes across every page boundary."""
    with SQLite2(absolute_path(f"_data/sqlite2/{name}")) as db:
        assert [row.value for row in db.table("characters").rows()] == ["x" + "é" * 2000]


@pytest.mark.parametrize("name", DATABASES)
def test_sqlite2_pages_offsets(name: str) -> None:
    """Test a row with so many columns that the offsets of the values continue in other pages."""
    with SQLite2(absolute_path(f"_data/sqlite2/{name}")) as db:
        rows = [list(row) for row in db.table("wide").rows()]

    assert rows == [[(f"column_{i}", f"value {i}") for i in range(700)]]


@pytest.mark.parametrize("name", DATABASES)
def test_sqlite2_keys(name: str) -> None:
    """Test that a primary key that is not an integer can be empty."""
    with SQLite2(absolute_path(f"_data/sqlite2/{name}")) as db:
        assert [(row.id, row.value) for row in db.table("keys").rows()] == [("first", "one"), (None, "two")]


@pytest.mark.parametrize("name", DATABASES)
def test_sqlite2_many(name: str) -> None:
    """Test that all rows are found in order if the table has more than one page, and a table without rows."""
    with SQLite2(absolute_path(f"_data/sqlite2/{name}")) as db:
        assert [row.value for row in db.table("many").rows()] == [f"value {i}" for i in range(500) if i != 100]
        assert list(db.table("nothing").rows()) == []


def test_sqlite2_invalid() -> None:
    """Test that files that are not an SQLite2 database are recognised."""
    with pytest.raises(InvalidDatabase, match="Invalid header magic"):
        SQLite2(BytesIO(b"SQLite format 3\x00".ljust(4096, b"\x00")))

    buf = bytearray(absolute_path("_data/sqlite2/little.db").read_bytes())
    db = SQLite2(BytesIO(buf[:1024]))
    with pytest.raises(InvalidPageNumber, match="Page number exceeds boundaries"):
        list(db.tables())

    buf[48:52] = b"\x00" * 4
    with pytest.raises(InvalidDatabase, match="Invalid byte order magic"):
        SQLite2(BytesIO(buf))


@pytest.mark.parametrize(
    ("buf", "match"),
    [
        (b"SQLite format 3\x00".ljust(1024, b"\x00"), "Invalid header magic"),
        (b"** This file contains an SQLite 2.1 database **\x00", "Invalid header magic"),
        (b"** This file contains an SQLite 2.1 database **".ljust(1024, b"\x00"), "Invalid byte order magic"),
    ],
)
def test_sqlite2_invalid_close(buf: bytes, match: str) -> None:
    """Test that the file is closed if it was opened using a path and is not an SQLite2 database."""
    fh = BytesIO(buf)
    with patch.object(Path, "open", return_value=fh), pytest.raises(InvalidDatabase, match=match):
        SQLite2(Path("invalid.db"))

    assert fh.closed


@pytest.mark.parametrize(
    ("patches", "match"),
    [
        pytest.param({0: "02000000"}, "Page 2 is in the same tree more than once", id="page-loop"),
        pytest.param({4: "fc03"}, "Cell at offset 1020 exceeds page 2", id="cell-offset"),
        pytest.param({14: "0800"}, "Loop in the cells of page 2", id="cell-loop"),
        # A cell at offset 900 with a key of 4 bytes, and with data of 200 and 300 bytes
        pytest.param({4: "8403", 900: "00000000040000000000c800"}, "exceeds the page", id="cell-size"),
        pytest.param({4: "8403", 900: "000000000400000000002c01"}, "exceeds the page", id="cell-size-overflow"),
        pytest.param({18: "0000"}, "Invalid row in the list of tables", id="empty-row"),
        pytest.param({26: "0c"}, "Table without a name or definition", id="table-name"),
        pytest.param({29: "1a"}, "Table without a name or definition", id="table-sql"),
        pytest.param({18: "1400"}, "Invalid offsets of the values", id="value-offsets"),
    ],
)
def test_sqlite2_corrupt(patches: dict[int, str], match: str) -> None:
    """Test that errors in page 2, which has the list of tables, are recognised."""
    buf = bytearray(absolute_path("_data/sqlite2/little.db").read_bytes())
    for offset, value in patches.items():
        data = bytes.fromhex(value)
        buf[1024 + offset : 1024 + offset + len(data)] = data

    with pytest.raises(InvalidDatabase, match=match):
        list(SQLite2(BytesIO(buf)).tables())


def test_sqlite2_invalid_sql() -> None:
    """Test that a table with an invalid definition raises the exception of SQLite2, and not the one of SQLite3."""
    buf = absolute_path("_data/sqlite2/little.db").read_bytes()
    buf = buf.replace(b"CREATE TABLE many (value VARCHAR(16))", b"CREATE TABLE many (value VARCHAR(16) ")

    with pytest.raises(InvalidSQL, match="Not a valid SQL list definition"):
        list(SQLite2(BytesIO(buf)).tables())
