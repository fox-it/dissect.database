from __future__ import annotations

import json
from typing import TYPE_CHECKING

from dissect.database.pff.tools.pff import main

if TYPE_CHECKING:
    from pathlib import Path

    import pytest

    from dissect.database.pff import PFF


def test_pff(deleted_pst: PFF, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture) -> None:
    """Test that the tool lists messages and exports them, also those that are deleted and their older versions."""
    path = tmp_path / "archive.pst"
    path.write_bytes(deleted_pst.fh.getvalue())
    export = tmp_path / "export"

    monkeypatch.setattr("sys.argv", ["dissect-pff", str(path), "--versions", "--eml", str(export)])
    main()
    lines = capsys.readouterr().out.splitlines()
    assert len(lines) == 99

    # These are also in PidTagDisplayTo of the messages
    recipients = [
        "cars.in.austin@gmail.com",
        "cars.in.dallas@gmail.com",
        "cars.in.houston1@gmail.com",
        "cars.in.sanantonio@gmail.com",
        "cars.in.elpaso@gmail.com",
    ]
    start = lines.index("<PSTFolder path='Top of Personal Folders/Deleted Items'>")
    assert lines[start + 1 : start + 5] == [
        "  <PSTAppointment date=2010-03-11 23:05:25.671000+00:00 type='IPM.Appointment' "
        "sender=stealin.your.cars@gmail.com recipients=[] subject='Ladies @ Dock'>",
        "    older version 1: <PSTAppointment date=2010-03-11 23:05:25.671000+00:00 type='IPM.Appointment' "
        f"sender=stealin.your.cars@gmail.com recipients={recipients} subject='Ladies @ Dock'> "
        "in <PSTFolder path='Top of Personal Folders/Calendar'>",
        "  <PSTMessage date=2010-03-11 23:02:33.984375+00:00 type='IPM.Note' "
        f"sender=stealin.your.cars@gmail.com recipients={recipients} subject='Saturday Night' (deleted)>",
        "    older version 1: <PSTMessage date=2010-03-11 23:02:33.984375+00:00 type='IPM.Note' "
        f"sender=stealin.your.cars@gmail.com recipients={recipients} subject='Saturday Night' (deleted)> "
        "in <PSTFolder path='Top of Personal Folders/Sent Items'>",
    ]

    files = {file.relative_to(export).as_posix() for file in export.rglob("*.eml")}
    assert len(files) == 74
    assert "Top of Personal Folders/Contacts/0x200304 Alice.eml" in files
    assert "Top of Personal Folders/Deleted Items/0x200584 Re_ got a job but need to act fast (deleted).eml" in files
    assert "Top of Personal Folders/Sent Items/0x200724 Saturday Night (older version 1) (deleted).eml" in files
    assert "Unknown folder/0x2007c4 Re_ Saturday Night (older version 1) (deleted).eml" in files

    monkeypatch.setattr("sys.argv", ["dissect-pff", str(path), "--folder", "contacts", "--json"])
    main()
    records = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert {record["folder"] for record in records} == {"Top of Personal Folders/Contacts"}
    names = [record["properties"]["PidTagSubject"] for record in records]
    assert names == ["Alice", "Paul", "steve", "Peter", "Tony", "business"]
