from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from dissect.database.pff import PFF
from dissect.database.pff.encoding import crypt_cyclic
from dissect.database.pff.util.compression import lzfu_decompress

if TYPE_CHECKING:
    from pytest_benchmark.fixture import BenchmarkFixture

# An archive is decompressed only once, but it is opened again for each benchmark run to prevent caching effects


@pytest.mark.benchmark
def test_benchmark_messages(exchange_ost: PFF, benchmark: BenchmarkFixture) -> None:
    """Benchmark reading all properties of all messages."""
    benchmark(lambda: [message.as_dict() for message in PFF(exchange_ost.fh).messages(deleted=False)])


@pytest.mark.benchmark
def test_benchmark_deleted_messages(deleted_pst: PFF, benchmark: BenchmarkFixture) -> None:
    """Benchmark the recovery of deleted messages."""
    benchmark(lambda: list(PFF(deleted_pst.fh).messages()))


@pytest.mark.benchmark
def test_benchmark_eml(pst: PFF, benchmark: BenchmarkFixture) -> None:
    """Benchmark the export of all messages to EML, including their attachments."""
    benchmark(lambda: [message.as_email().as_bytes() for message in PFF(pst.fh).messages()])


@pytest.mark.benchmark
def test_benchmark_crypt_cyclic(pst: PFF, benchmark: BenchmarkFixture) -> None:
    """Benchmark the cyclic encoding with a block of the largest size."""
    benchmark(crypt_cyclic, pst.read(0, 8176), 0x12345678)


@pytest.mark.benchmark
def test_benchmark_lzfu_decompress(ansi_pst: PFF, benchmark: BenchmarkFixture) -> None:
    """Benchmark the decompression of an RTF body of 27 kilobytes."""
    data = ansi_pst.get_message(0x200024).get("PidTagRtfCompressed")
    benchmark(lzfu_decompress, data)
