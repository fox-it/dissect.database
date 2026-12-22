from __future__ import annotations

from dissect.cstruct import u16

from dissect.database.pff.c_msg import c_msg
from dissect.database.pff.util.crc import compute_crc

DICTIONARY_SIZE = 4096
DICTIONARY = (
    b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor "
    b"MS Sans SerifSymbolArialTimes New RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\"
    b"fs20\\b\\i\\u\\tab\\tx"
)


def lzfu_decompress(data: bytes) -> bytes:
    """Rich Text Format (RTF) Compression (LZFu) decompression implementation.

    Args:
        data: The compressed data, including the header.

    References:
        - https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxrtfcp/65dfe2df-1b69-43fc-8ebd-21819a7463fb
        - https://github.com/delimitry/compressed_rtf/blob/master/compressed_rtf/compressed_rtf.py
        - https://blog.didierstevens.com/2018/10/22/new-tool-decompress_rtf-py/
    """
    header_size = len(c_msg.RTFHeader)
    if len(data) < header_size:
        raise ValueError(f"Data must be {header_size} bytes or longer")

    header = c_msg.RTFHeader(data)
    buf = data[header_size : header.COMPSIZE + len(c_msg.DWORD)]

    if header.COMPTYPE == c_msg.RTFCompressionType.UNCOMPRESSED:
        return buf[: header.RAWSIZE]

    if header.COMPTYPE != c_msg.RTFCompressionType.COMPRESSED:
        raise ValueError(f"Data is not LZFu compressed, unknown compression type {header.COMPTYPE!r}")

    if compute_crc(buf) != header.CRC:
        raise ValueError("Compressed crc mismatch")

    # The dictionary is a circular buffer that holds the last 4096 bytes of the output, preceded by common RTF words.
    # This means that a reference to the dictionary is also a reference to a position further back in the output.
    result = bytearray(DICTIONARY)
    offset = 0

    try:
        while True:
            control = buf[offset]
            offset += 1

            for i in range(8):
                if not control & (1 << i):
                    result.append(buf[offset])
                    offset += 1
                    continue

                reference = u16(buf[offset : offset + 2], ">")
                offset += 2

                distance = (len(result) - (reference >> 4)) % DICTIONARY_SIZE
                if distance == 0:
                    # A reference to the current write position marks the end of the data
                    return bytes(result[len(DICTIONARY) :])

                if (start := len(result) - distance) < 0:
                    raise ValueError("Reference to a part of the dictionary that is not in use yet")

                # A match can run past the end of the output, it then repeats itself
                length = (reference & 0xF) + 2
                match = result[start : start + length]
                result += match if distance >= length else (match * length)[:length]
    except IndexError:
        raise ValueError("Unexpected end of compressed data") from None
