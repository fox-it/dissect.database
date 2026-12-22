from __future__ import annotations

import hashlib

from dissect.database.pff.encoding import crypt_cyclic, crypt_permute_decode, crypt_permute_encode

data = b"Hello world!\r\n" * 128


def test_crypt_permutate() -> None:
    """Test the permutative encoding, also with data from an archive."""
    enc = crypt_permute_encode(data)
    dec = crypt_permute_decode(enc)
    assert dec == data

    # Source: the block at offset 0x76c0 in Outlook_4483F2012G4_ladministrator.pst, see conftest.py
    enc = bytes.fromhex(
        "5b41ff934c41414141414141a6136e41aa4141413623884126414141a8238841"
        "e241414113df62414141414162df624141414141ccdf0441414141414541ea41"
        "fd41ea418241ea41fa414c41c9418241ea415941eb414541ea41fd41ea418241"
        "ea41fa414c41c9418241ea415941eb414c4177418641fd41fa41ea410641a841"
        "41417f417441604189415b41"
    )
    assert crypt_permute_decode(enc) == bytes.fromhex(
        "7e00ecbc2000000000000000b50206004000000001301f006000000004301f00"
        "80000000023603000000000003360300000000000a360b000000000044006500"
        "6c00650074006500640020004900740065006d007300440065006c0065007400"
        "6500640020004900740065006d007300200066006f006c006400650072000400"
        "00000c0014003c0056007e00"
    )


def test_crypt_cyclic() -> None:
    """Test the cyclic encoding."""
    key = 0x12345678  # example lower DWORD of BID
    enc = crypt_cyclic(data, key)

    # The output of the C code of Microsoft for the same data and key
    # https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-pst/9979fc01-0a3e-496f-900f-a6a867951f23
    assert hashlib.sha256(enc).hexdigest() == "25b12bf2f7ba1be6aa1ec4f4e427735235863c19d40e701f6d672ea430f93add"

    dec = crypt_cyclic(enc, key)
    assert dec == data
