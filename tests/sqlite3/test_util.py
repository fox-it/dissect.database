from __future__ import annotations

import os
from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from dissect.database.sqlite3.util import find_sidecar, parse_table_columns_constraints

if TYPE_CHECKING:
    from pathlib import Path

testdata = [
    pytest.param(
        "CREATE TABLE foo (column1, column2 INTEGER NOT NULL PRIMARY KEY)",
        (
            "column2",
            [
                ("column1", ""),
                ("column2", "INTEGER NOT NULL PRIMARY KEY"),
            ],
            [],
        ),
        id="create-table-simple",
    ),
    pytest.param(
        "CREATE TABLE something (\n  column1 INTEGER NOT NULL,\n  column2 INTEGER NOT NULL,\n"
        "value,\n  PRIMARY KEY ( column1, column2)\n);",
        (
            None,
            [
                ("column1", "INTEGER NOT NULL"),
                ("column2", "INTEGER NOT NULL"),
                ("value", ""),
            ],
            [
                "PRIMARY KEY ( column1, column2)",
            ],
        ),
        id="create-table-constraint-pk",
    ),
    pytest.param(
        "GaRbAgE FoOoOoO ( \n\tcolumn1\n\tsome expression (with (nested (braces))), "
        "column2 (()), CONSTRAINT (with( some\n(braces\n)\n))\n)",
        (
            None,
            [
                ("column1", "some expression (with (nested (braces)))"),
                ("column2", "(())"),
            ],
            [
                "CONSTRAINT (with( some\n(braces\n)\n))",
            ],
        ),
        id="create-table-nested-braces",
    ),
    pytest.param(
        "CREATE TABLE bar (column1, column2 INTEGER NOT NULL, PRIMARY KEY ( column2 ))",
        (
            "column2",
            [
                ("column1", ""),
                ("column2", "INTEGER NOT NULL"),
            ],
            [
                "PRIMARY KEY ( column2 )",
            ],
        ),
        id="create-table-empty-column-constraint-pk",
    ),
    pytest.param(
        "CREATE TABLE bla (column1, column2 INTEGER NOT NULL, PRIMARY KEY ( column1, column2 ))",
        (
            None,
            [
                ("column1", ""),
                ("column2", "INTEGER NOT NULL"),
            ],
            [
                "PRIMARY KEY ( column1, column2 )",
            ],
        ),
        id="create-table-empty-column-constraint-multiple-pk",
    ),
    pytest.param(
        "CREATE TABLE bla (userId, test, UNIQUE(userId, test))",
        (
            None,
            [
                ("userId", ""),
                ("test", ""),
            ],
            [
                "UNIQUE(userId, test)",
            ],
        ),
        id="create-table-unique-constraint",
    ),
    pytest.param(
        "CREATE TABLE something (\n  column1, -- comment\n  column2\n)",
        (
            None,
            [
                ("column1", ""),
                ("column2", ""),
            ],
            [],
        ),
        id="create-table-newline-comments",
    ),
    pytest.param(
        'CREATE TABLE foo (\n  "column-1",\n  "column--2", -- comment\n  "column-`-\'-3" -- comment, "column-\\"4"\n)',
        (
            None,
            [
                ("column-1", ""),
                ("column--2", ""),
                ("column-`-'-3", ""),
            ],
            [],
        ),
        id="create-table-newline-comments-quotes-backticks",
    ),
    # Windows Index database
    pytest.param(
        "CREATE TABLE TableName (Id INTEGER PRIMARY KEY, UniqueKey TEXT NOT NULL UNIQUE, Name TEXT NOT NULL)",
        (
            "Id",
            [
                ("Id", "INTEGER PRIMARY KEY"),
                ("UniqueKey", "TEXT NOT NULL UNIQUE"),  # <- this should not end up in the constraints list
                ("Name", "TEXT NOT NULL"),
            ],
            [],
        ),
        id="create-table-unique-in-column-name",
    ),
    # Mozilla Firefox moz_places
    pytest.param(
        "CREATE TABLE moz_places (   id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR, rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0, hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL, frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER , guid TEXT, foreign_count INTEGER DEFAULT 0 NOT NULL, url_hash INTEGER DEFAULT 0 NOT NULL , description TEXT, preview_image_url TEXT, origin_id INTEGER REFERENCES moz_origins(id))",  # noqa: E501
        (
            "id",
            [
                ("id", "INTEGER PRIMARY KEY"),
                ("url", "LONGVARCHAR"),
                ("title", "LONGVARCHAR"),
                ("rev_host", "LONGVARCHAR"),
                ("visit_count", "INTEGER DEFAULT 0"),
                ("hidden", "INTEGER DEFAULT 0 NOT NULL"),
                ("typed", "INTEGER DEFAULT 0 NOT NULL"),
                ("frecency", "INTEGER DEFAULT -1 NOT NULL"),
                ("last_visit_date", "INTEGER"),
                ("guid", "TEXT"),
                ("foreign_count", "INTEGER DEFAULT 0 NOT NULL"),  # <- this should not end up in the constraints list
                ("url_hash", "INTEGER DEFAULT 0 NOT NULL"),
                ("description", "TEXT"),
                ("preview_image_url", "TEXT"),
                ("origin_id", "INTEGER REFERENCES moz_origins(id)"),
            ],
            [],
        ),
        id="create-table-firefox-foreign-in-column-name",
    ),
    # Primary key constraint with multiple parts, but not a compound/composite constraint.
    pytest.param(
        'CREATE TABLE "example"("foo" INTEGER, "bar" TEXT NOT NULL, PRIMARY KEY("foo" AUTOINCREMENT))',
        (
            "foo",
            [
                ("foo", "INTEGER"),
                ("bar", "TEXT NOT NULL"),
            ],
            [
                'PRIMARY KEY("foo" AUTOINCREMENT)',
            ],
        ),
        id="primary-key-constraint-multiple-parts",
    ),
]


@pytest.mark.parametrize(("sql", "result"), testdata)
def test_parse_table_columns_constraints(sql: str, result: tuple) -> None:
    assert parse_table_columns_constraints(sql) == result


def test_find_sidecar(tmp_path: Path) -> None:
    """Test that a file next to a database is found by the path or file-like object, unless it is not a usable file."""
    path = tmp_path / "test.db"
    path.touch()
    path.with_name("test.db-journal").write_bytes(b"journal")
    path.with_name("test.db-wal").touch()
    path.with_name("test.db-shm").mkdir()

    with path.open("rb") as fh, os.fdopen(fh.fileno(), "rb", closefd=False) as fh_without_name:
        assert find_sidecar(path, "-journal") == tmp_path / "test.db-journal"
        assert find_sidecar(fh, "-journal") == tmp_path / "test.db-journal"
        assert find_sidecar(path, "-wal") is None
        assert find_sidecar(path, "-shm") is None
        assert find_sidecar(path, "-missing") is None

        # The name of the first one is the number of the file descriptor
        assert find_sidecar(fh_without_name, "-journal") is None
        assert find_sidecar(BytesIO(), "-journal") is None
