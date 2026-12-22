from __future__ import annotations

from typing import TYPE_CHECKING

import pytest
from dissect.cstruct import u32

from dissect.database.pff.c_ndb import c_ndb
from dissect.database.pff.ltp import TableContext
from dissect.database.pff.property import PROPERTY_TAGS

if TYPE_CHECKING:
    from dissect.database.pff import PFF


@pytest.mark.parametrize("name", ["pst", "ansi_pst", "exchange_ost"])
def test_table_context(name: str, request: pytest.FixtureRequest) -> None:
    """Test that the tables of a folder have the same items and values as the items, for every file format."""
    pff: PFF = request.getfixturevalue(name)

    # The size in a table is not always up to date
    ignore = {PROPERTY_TAGS["PidTagMessageSize"][0]}
    if name == "exchange_ost":
        # The values of this column are not in the heap of the table in the 4K format, see the README
        ignore.add(PROPERTY_TAGS["PidTagSentRepresentingName"][0])

    for folder in pff.folders(deleted=False):
        if folder.is_search_folder:
            continue

        for type, objects in (
            (c_ndb.NIDType.HIERARCHY_TABLE, folder.folders(deleted=False)),
            (c_ndb.NIDType.CONTENTS_TABLE, folder.messages(deleted=False)),
            (c_ndb.NIDType.ASSOC_CONTENTS_TABLE, folder.associated(deleted=False)),
        ):
            # A table has the NID of the folder, but with another type
            rows = {row.id: row for row in TableContext(pff.get_node(folder.node.nid & ~c_ndb.NID_TYPE_MASK | type))}
            properties = {obj.node.nid: obj.properties for obj in objects}
            assert rows.keys() == properties.keys()

            for nid, row in rows.items():
                for id in row:
                    if id in properties[nid] and id not in ignore:
                        assert row.get(id) == properties[nid].get(id)


def test_multiple_values(deleted_pst: PFF) -> None:
    """Test properties that have multiple values, both of a fixed and of a variable size."""
    contacts = {message.subject: message for message in deleted_pst.folder("Contacts").messages()}
    assert contacts["Alice"].get("PidLidFileUnderList") == [0x8017, 0x8037, 0x3A16, 0x8019, 0x8018]

    # The members of a distribution list are entry IDs, which end with the NID of the contact
    members = contacts.pop("business").get("PidLidDistributionListMembers")
    assert {u32(member[-4:]) for member in members} == {contact.node.nid for contact in contacts.values()}
