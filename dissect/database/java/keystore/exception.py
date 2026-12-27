from __future__ import annotations

from contextlib import contextmanager
from typing import TYPE_CHECKING

from dissect.database.exception import Error

if TYPE_CHECKING:
    from collections.abc import Iterator


class KeyStoreError(Error):
    """The keystore is corrupt, or not of a supported format."""


class InvalidPasswordError(KeyStoreError):
    """The password is incorrect."""


@contextmanager
def convert_errors(message: str) -> Iterator[None]:
    """Convert the errors that are the result of parsing corrupt data to a :class:`KeyStoreError`."""
    try:
        yield
    except (EOFError, KeyError, OverflowError, TypeError, ValueError) as e:
        raise KeyStoreError(f"{message}: {e}") from e
