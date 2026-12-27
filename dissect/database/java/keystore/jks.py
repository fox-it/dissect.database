from __future__ import annotations

import hashlib
from typing import TYPE_CHECKING, BinaryIO

from asn1crypto import core, keys
from dissect.util.serialization.java.stream import ObjectInputStream
from dissect.util.serialization.java.stream.object import decode_mutf8
from dissect.util.ts import from_unix_ms

from dissect.database.java.keystore.c_jks import c_jks
from dissect.database.java.keystore.crypto import DIGEST_SIZE, OID_JCEKS_PROTECTOR
from dissect.database.java.keystore.entry import Certificate, Entry
from dissect.database.java.keystore.exception import KeyStoreError

if TYPE_CHECKING:
    from collections.abc import Iterator


class Jks:
    """Reader of JKS and JCEKS keystores, the formats of Java itself.

    JCEKS is the same format as JKS, except for its magic value and that it can also have secret keys. The encryption of
    a key doesn't depend on the format: a keystore that is converted from JKS to JCEKS keeps the encryption of JKS.

    References:
        - https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/sun/security/provider/JavaKeyStore.java
        - https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/com/sun/crypto/provider/JceKeyStore.java
    """

    # The keystore has a digest that depends on its password, and only the keys are encrypted
    is_encrypted = True

    def __init__(self, fh: BinaryIO):
        self.fh = fh
        self.fh.seek(0)

        header = c_jks.Header(self.fh)
        self.type = "JKS" if header.magic == c_jks.JKS_MAGIC else "JCEKS"
        self.version = header.version
        self.count = header.count

        # Java writes version 2 since the first release that has keystores, which is 1.2
        if self.version != 2:
            raise KeyStoreError(f"Unsupported version of {self.type} keystore: {self.version}")

    def verify(self, password: str) -> bool:
        # The digest follows the last entry, which isn't always the end of the file
        self.fh.seek(len(c_jks.Header))
        for _ in range(self.count):
            self._read_entry()
        size = self.fh.tell()

        self.fh.seek(0)
        data = self.fh.read(size)
        digest = hashlib.sha1(password.encode("utf-16-be") + b"Mighty Aphrodite" + data).digest()
        return digest == self.fh.read(DIGEST_SIZE)

    def entries(self, password: str | None = None) -> Iterator[Entry]:
        offset = len(c_jks.Header)
        for _ in range(self.count):
            self.fh.seek(offset)
            entry = self._read_entry(password)
            offset = self.fh.tell()
            yield entry

    def _read_entry(self, password: str | None = None) -> Entry:
        header = c_jks.EntryHeader(self.fh)
        alias = decode_mutf8(header.alias.value)
        try:
            creation_date = from_unix_ms(header.date)
        except OverflowError:
            # Java supports dates beyond the year 9999
            creation_date = None

        if header.tag == c_jks.TAG_PRIVATE_KEY:
            encrypted_key = c_jks.Data(self.fh).value
            certificates = [self._read_certificate() for _ in range(c_jks.uint32(self.fh))]
            return Entry("private key", alias, creation_date, certificates, encrypted_key, password)

        if header.tag == c_jks.TAG_TRUSTED_CERTIFICATE:
            return Entry("trusted certificate", alias, creation_date, [self._read_certificate()])

        if header.tag == c_jks.TAG_SECRET_KEY:
            return Entry("secret key", alias, creation_date, [], self._read_secret_key(), password)

        raise KeyStoreError(f"Unknown type of entry: {header.tag}")

    def _read_certificate(self) -> Certificate:
        return Certificate(decode_mutf8(c_jks.Utf(self.fh).value), c_jks.Data(self.fh).value)

    def _read_secret_key(self) -> bytes:
        """Read a serialized ``javax.crypto.SealedObject``, and convert it to the structure that private keys have."""
        sealed = ObjectInputStream(self.fh).read_object()
        info = keys.EncryptedPrivateKeyInfo(
            {
                "encryption_algorithm": {
                    "algorithm": OID_JCEKS_PROTECTOR,
                    "parameters": core.load(sealed["encodedParams"]),
                },
                "encrypted_data": sealed["encryptedContent"],
            }
        )
        return info.dump()
