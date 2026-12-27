from __future__ import annotations

import gzip
import hashlib
from datetime import datetime
from io import BytesIO

import pytest

from dissect.database.java.keystore import InvalidPasswordError, KeyStore, KeyStoreError
from tests._util import absolute_path

# SHA-256 digests of the certificates and keys, according to Java and OpenSSL. The keystores and digests are created by
# tests/_tools/java/keystore/generate_keystores.sh.
SERVER = "4ac71cfe0a039440148875707688069fcdefa212e15d31bd01f80f21fa050b06"
INTERMEDIATE = "9303ae5392b43bdd8ea8410af92cb4583151aa95e0e2064d31e32bc848f37bd8"
ROOT = "f7d35accfe9edd712832dcd91a9ec12412d4c66f153cfada99fa73dea57f76c9"
OTHER_INTERMEDIATE = "03db364d7429880d43f09c37280418c35e640dc49d4f75b25e2a96e307de4b31"
SERVER_KEY = "140c434a6dd6b5315c87eabb6671e4d47d95ecde219368082edf69059d51d430"
AES_KEY = "bc908a98fa212904bfae276acd1df443cab323a03a507635c5e91578ebf4e748"
HADOOP_KEY = "409ba8add857d150ec6a889b05bbf3d3d0bc951ade397ff1c184dc2504f250c6"

# The type, certificates and key of each entry, which are the same in every keystore
ENTRIES = {
    "server": ("private key", [SERVER, INTERMEDIATE, ROOT], ("RSA", SERVER_KEY)),
    None: ("private key", [SERVER, INTERMEDIATE, ROOT], ("RSA", SERVER_KEY)),
    "root 🔑": ("trusted certificate", [ROOT], None),
    "aes": ("secret key", [], ("AES", AES_KEY)),
    "password": ("secret key", [], ("PBEWithMD5AndDES", hashlib.sha256(b"correct horse").hexdigest())),
    "other": ("certificate", [OTHER_INTERMEDIATE], None),
}


def read_keystore(name: str) -> bytes:
    return gzip.decompress(absolute_path(f"_data/java/keystore/{name}.gz").read_bytes())


def date(time: str) -> datetime:
    return datetime.fromisoformat(f"2026-12-23T{time}+00:00")


@pytest.mark.parametrize(
    ("name", "type", "version", "password", "key_password", "creation_dates"),
    [
        pytest.param(
            "keystore.jks",
            "JKS",
            2,
            "changeit",
            "pässwörd",
            {"root 🔑": date("10:07:43.997"), "server": date("10:07:43.954")},
            id="jks",
        ),
        pytest.param(
            "converted.jceks",
            "JCEKS",
            2,
            "changeit2",
            "pässwörd",
            {"root 🔑": date("10:07:43.997"), "server": date("10:07:43.954")},
            id="jceks-converted-from-jks",
        ),
        pytest.param(
            "keystore.jceks",
            "JCEKS",
            2,
            "pässwörd",
            "pässwörd",
            {
                "password": date("10:07:44.847"),
                "aes": date("10:07:44.728"),
                "root 🔑": date("10:07:44.660"),
                "server": date("10:07:44.493"),
            },
            id="jceks",
        ),
        # PKCS#12 only has the creation date of keys, and only if the keystore is created by Java
        pytest.param(
            "keystore.p12",
            "PKCS12",
            3,
            "pässwörd",
            "pässwörd",
            {
                "password": date("10:07:45.013"),
                "aes": date("10:07:45.076"),
                "server": date("10:07:45.125"),
                "root 🔑": None,
            },
            id="pkcs12",
        ),
        pytest.param(
            "legacy.p12",
            "PKCS12",
            3,
            "changeit",
            "changeit",
            {"server": date("10:07:44.056"), "root 🔑": None},
            id="pkcs12-legacy",
        ),
        pytest.param(
            "passwordless.p12",
            "PKCS12",
            3,
            None,
            None,
            {"root 🔑": None},
            id="pkcs12-passwordless",
        ),
        pytest.param(
            "openssl.p12",
            "PKCS12",
            3,
            "changeit",
            "changeit",
            {None: None, "other": None},
            id="pkcs12-openssl",
        ),
    ],
)
def test_keystore(
    name: str,
    type: str,
    version: int,
    password: str | None,
    key_password: str | None,
    creation_dates: dict[str | None, datetime | None],
) -> None:
    """Test that the entries of a keystore are the same for every format."""
    keystore = KeyStore(BytesIO(read_keystore(name)))
    assert keystore.type == type
    assert keystore.version == version

    assert keystore.decrypted == (password is None)
    keystore.decrypt(password or "any password")
    assert keystore.decrypted

    entries = list(keystore.entries())
    assert {entry.alias: entry.creation_date for entry in entries} == creation_dates

    for entry in entries:
        # Only the entries with a key that has its own password are not decrypted yet
        assert entry.decrypted == (not entry.is_key or password == key_password)
        if not entry.decrypted:
            entry.decrypt(key_password)
            assert entry.decrypted

        key = (entry.key.algorithm, hashlib.sha256(entry.key.data).hexdigest()) if entry.is_key else entry.key
        certificates = [hashlib.sha256(certificate.data).hexdigest() for certificate in entry.certificates]
        assert (entry.type, certificates, key) == ENTRIES[entry.alias]
        assert {certificate.type for certificate in entry.certificates} <= {"X.509"}


@pytest.mark.parametrize("name", ["keystore.jks", "keystore.jceks", "keystore.p12", "legacy.p12", "openssl.p12"])
def test_invalid_password(name: str) -> None:
    """Test that a keystore and its keys stay encrypted with an invalid password."""
    keystore = KeyStore(BytesIO(read_keystore(name)))
    with pytest.raises(InvalidPasswordError):
        keystore.decrypt("invalid")
    assert not keystore.decrypted

    for entry in keystore.entries():
        if entry.is_key:
            with pytest.raises(InvalidPasswordError):
                entry.decrypt("invalid")
            assert not entry.decrypted
            assert entry.key is None


def test_encrypted_certificates() -> None:
    """Test that only the certificates of a PKCS#12 keystore are missing until it is decrypted."""
    keystore = KeyStore(BytesIO(read_keystore("keystore.p12")))

    entries = list(keystore.entries())
    assert [entry.alias for entry in entries] == ["password", "aes", "server"]
    assert not any(entry.certificates for entry in entries)


def test_corrupt_keystore() -> None:
    """Test that the entries before the corrupt part of a keystore can still be read."""
    entries = KeyStore(BytesIO(read_keystore("keystore.jks")[:-100])).entries()

    assert next(entries).alias == "root 🔑"
    with pytest.raises(KeyStoreError, match="Unable to read keystore"):
        next(entries)


def test_application_key() -> None:
    """Test that a key of a class of the application itself is returned as the serialized object."""
    keystore = KeyStore(BytesIO(read_keystore("hadoop.jceks")))
    keystore.decrypt("changeit")
    keys = {entry.alias: entry.key for entry in keystore.entries()}

    assert keys["hadoop@0"].algorithm == "AES/CTR/NoPadding"
    assert hashlib.sha256(keys["hadoop@0"].data).hexdigest() == HADOOP_KEY

    assert keys["hadoop"].algorithm == "org.apache.hadoop.crypto.key.JavaKeyStoreProvider$KeyMetadata"
    assert b'"cipher":"AES/CTR/NoPadding","bitLength":256' in keys["hadoop"].data


def test_trailing_data() -> None:
    """Test that data after the end of a keystore doesn't affect its decryption, like in Java."""
    keystore = KeyStore(BytesIO(read_keystore("keystore.jks") + b"\n"))
    keystore.decrypt("changeit")
    assert keystore.decrypted


def test_creation_date_out_of_range() -> None:
    """Test that an entry without a valid creation date can still be read."""
    data = bytearray(read_keystore("keystore.jks"))
    data[29:37] = b"\x7f" + b"\xff" * 7  # The creation date of the first entry

    entries = KeyStore(BytesIO(data)).entries()
    assert [(entry.alias, entry.creation_date) for entry in entries] == [
        ("root 🔑", None),
        ("server", date("10:07:43.954")),
    ]


@pytest.mark.parametrize(
    ("data", "message"),
    [
        pytest.param(b"-----BEGIN CERTIFICATE-----", "Not a JKS, JCEKS or PKCS#12 keystore", id="other-format"),
        pytest.param(
            b"\xfe\xed\xfe\xed\x00\x00\x00\x01\x00\x00\x00\x00",
            "Unsupported version of JKS keystore: 1",
            id="unsupported-version",
        ),
        pytest.param(b"\x30\x80\x02\x01\x03\x30", "Unable to open keystore", id="truncated-pkcs12"),
    ],
)
def test_unsupported_keystore(data: bytes, message: str) -> None:
    """Test the errors for files that are not a keystore, or not one that can be read."""
    with pytest.raises(KeyStoreError, match=message):
        KeyStore(BytesIO(data))
