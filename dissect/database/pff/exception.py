from __future__ import annotations

from dissect.database.exception import Error


class InvalidDatabase(Error, ValueError):
    pass


class MissingBlock(InvalidDatabase):
    pass
