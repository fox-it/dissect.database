from __future__ import annotations

from unittest.mock import Mock

import pytest

from dissect.database.sqlite3.sqlite3 import Column, Row, Table


def test_row_filled_with_defaults() -> None:
    mocked_table = Mock()
    mocked_table.columns = [
        Column("test", "DEFAULT 1"),
        Column("test2", "DEFAULT 2"),
        Column("test3", "TEXT DEFAULT 'hello people'"),
    ]
    mocked_cell = Mock()
    mocked_cell.values = [20]
    result_row = Row(table=mocked_table, cell=mocked_cell)

    assert result_row.get("test") == 20
    assert result_row.get("test2") == 2
    assert result_row.get("test3") == "hello people"


def test_row_more_cells() -> None:
    mocked_table = Mock()
    mocked_table.columns = [
        Column("test", "DEFAULT 1"),
    ]
    mocked_table._row_number_column = None

    mocked_cell = Mock()
    mocked_cell.values = [20, 22, 33]
    result_row = Row(table=mocked_table, cell=mocked_cell)

    assert result_row.get("test") == 20
    assert result_row._unknowns == [22, 33]


@pytest.mark.parametrize(
    ("columns", "expected"),
    [
        ("id INTEGER PRIMARY KEY, value TEXT", 5),
        ("id integer, value TEXT, PRIMARY KEY (id)", 5),
        ("id INT PRIMARY KEY, value TEXT", None),
        ("id VARCHAR(16), value TEXT, PRIMARY KEY (id)", None),
    ],
)
def test_row_null_primary_key(columns: str, expected: int | None) -> None:
    """Test that only a primary key of the type INTEGER without a value is the number of the row."""
    table = Table(Mock(), "table", "foo", "foo", 2, f"CREATE TABLE foo ({columns})")
    row = Row(table, Mock(key=5, values=[None, "text"]))

    assert table.primary_key == "id"
    assert row.id == expected
    assert row.value == "text"
