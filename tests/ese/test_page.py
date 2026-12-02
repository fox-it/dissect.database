from __future__ import annotations

from unittest.mock import Mock

from dissect.database.ese.c_ese import c_ese
from dissect.database.ese.page import Page


def test_tag_state() -> None:
    mock_esedb = Mock()
    mock_esedb.has_small_pages = True

    mock_header = bytes(
        c_ese.PGHDR(
            itagState=0x2069,
        )
    )

    page = Page(mock_esedb, 0, mock_header)
    assert page.tag_reserved == 2
    assert page.tag_count == 0x69

    mock_header = bytes(
        c_ese.PGHDR(
            itagState=0x0069,
        )
    )

    page = Page(mock_esedb, 0, mock_header)
    assert page.tag_reserved == 1
    assert page.tag_count == 0x69
