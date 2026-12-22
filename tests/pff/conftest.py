from __future__ import annotations

from io import BytesIO
from typing import TYPE_CHECKING

import pytest

from dissect.database.pff import PFF
from tests._util import open_file_gz

if TYPE_CHECKING:
    from collections.abc import Iterator


def open_archive(name: str) -> Iterator[PFF]:
    """Open an archive that is compressed with gzip."""
    for fh in open_file_gz(f"_data/pff/{name}"):
        # Going back and forth through the gzip layer is too slow
        yield PFF(BytesIO(fh.read()))


@pytest.fixture(scope="module")
def pst() -> Iterator[PFF]:
    """PST file in the Unicode format."""
    # Source: PST.zip in https://downloads.digitalcorpora.org/corpora/files/filetypes1/
    yield from open_archive("Outlook_4483S2009G5_ladministrator.pst.gz")


@pytest.fixture(scope="module")
def ansi_pst() -> Iterator[PFF]:
    """PST file of Outlook 2000, in the ANSI format."""
    # Source: PST.zip in https://downloads.digitalcorpora.org/corpora/files/filetypes1/
    # This is the mailbox of Jean in https://digitalcorpora.org/corpora/scenarios/m57-jean/
    yield from open_archive("Outlook_M57_Jean_Jean.pst.gz")


@pytest.fixture(scope="module")
def deleted_folder_pst() -> Iterator[PFF]:
    """PST file in the ANSI format, of which one of the folders is deleted."""
    # Source: PST.zip in https://downloads.digitalcorpora.org/corpora/files/filetypes1/
    # This is the mailbox of the administrator in https://digitalcorpora.org/corpora/scenarios/m57-jean/
    yield from open_archive("Outlook_M57_Jean_admin.pst.gz")


@pytest.fixture(scope="module")
def exchange_ost() -> Iterator[PFF]:
    """OST file of a mailbox on an Exchange server, in the format with larger pages and compressed blocks."""
    # Source: https://github.com/epfromer/pst-extractor/blob/master/src/__tests__/testdata/mtnman1965@outlook.com.ost
    yield from open_archive("mtnman1965@outlook.com.ost.gz")


@pytest.fixture(scope="module")
def ole_ost() -> Iterator[PFF]:
    """OST file of a mailbox on an Exchange server, with emails that have pictures as OLE objects."""
    # Source: https://github.com/aspose-email/Aspose.Email-for-.NET/blob/master/Examples/Data/MAPI/SampleOstFile.ost
    yield from open_archive("SampleOstFile.ost.gz")


@pytest.fixture(scope="module")
def deleted_pst() -> Iterator[PFF]:
    """PST file of which almost all messages are deleted, also from the Deleted Items folder."""
    # Source: PST.zip in https://downloads.digitalcorpora.org/corpora/files/filetypes1/
    yield from open_archive("Outlook_4483S2010G5_Administrator.pst.gz")


@pytest.fixture(scope="module")
def backup_pst() -> Iterator[PFF]:
    """Backup of the messages in the previous file, made before they were deleted."""
    # Source: PST.zip in https://downloads.digitalcorpora.org/corpora/files/filetypes1/
    yield from open_archive("Outlook_4483S2010G5_Administrator_backup.pst.gz")


@pytest.fixture(scope="module")
def outdated_pst() -> Iterator[PFF]:
    """PST file with an outdated header, which refers to a page that is already overwritten."""
    # Source: https://github.com/aspose-email/Aspose.Email-for-.NET/blob/master/Examples/Data/MAPI/AddingBulkMessagesWithImprovedPerformance.pst
    # This is made by the library of Aspose, not by Outlook
    yield from open_archive("AddingBulkMessagesWithImprovedPerformance.pst.gz")


@pytest.fixture(scope="module")
def welcome_pst() -> Iterator[PFF]:
    """PST file with only the welcome message of Outlook 2003, which has images in its HTML body."""
    # Source: PST.zip in https://downloads.digitalcorpora.org/corpora/files/filetypes1/
    yield from open_archive("Outlook_4483F2012G4_ladministrator.pst.gz")
