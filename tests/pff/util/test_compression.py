from __future__ import annotations

import pytest

from dissect.database.pff.util.compression import lzfu_decompress

# The examples of Microsoft. In the second one, a match runs past the end of the output.
# https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxrtfcp/029bff74-8c00-402e-ac2b-0210a5f57371
# https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxrtfcp/421a2da5-7752-4985-8981-0f19f1e5b687
VECTORS = [
    (
        b"-\x00\x00\x00+\x00\x00\x00LZFu\xf1\xc5\xc7\xa7\x03\x00\n\x00"
        b"rcpg125B2\n\xf3 hel\t\x00 bw\x05\xb0ld}\n\x80\x0f\xa0",
        b"{\\rtf1\\ansi\\ansicpg1252\\pard hello world}\r\n",
    ),
    (
        bytes.fromhex("1a0000001c0000004c5a4675e2d44b51410004205758595a0d6e7d010eb0"),
        b"{\\rtf1 WXYZWXYZWXYZWXYZWXYZ}",
    ),
]


@pytest.mark.parametrize(("encoded", "plaintext"), VECTORS)
def test_lzfu_decompression(encoded: bytes, plaintext: bytes) -> None:
    """Test the decompression of RTF."""
    assert lzfu_decompress(encoded) == plaintext
