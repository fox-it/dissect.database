from __future__ import annotations

import re
from typing import TYPE_CHECKING, BinaryIO

from dissect.database.java.keystore.c_jks import c_jks
from dissect.database.java.keystore.exception import InvalidPasswordError, KeyStoreError, convert_errors

try:
    from dissect.database.java.keystore.jks import Jks
    from dissect.database.java.keystore.pkcs12 import Pkcs12

    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.database.java.keystore.entry import Entry

# An ASN.1 sequence that starts with version 3
RE_PKCS12 = re.compile(rb"\x30(?:[\x00-\x80]|\x81.|\x82..|\x83...|\x84....)\x02\x01\x03", re.DOTALL)


class KeyStore:
    """A Java keystore, in any of the formats that the JDK supports: JKS, JCEKS and PKCS#12.

    Example:
        .. code-block:: python

            with open("keystore.jks", "rb") as fh:
                keystore = KeyStore(fh)
                keystore.decrypt("changeit")
                for entry in keystore.entries():
                    if not entry.decrypted:
                        entry.decrypt("password of the key")
                    print(entry.alias, entry.creation_date, entry.certificates, entry.key)

    Args:
        fh: A file-like object of the keystore.

    Attributes:
        type: The type of the keystore, with the name that Java has for it: ``JKS``, ``JCEKS`` or ``PKCS12``.
        version: The version of the format.
        decrypted: Whether the keystore is decrypted. Keystores without a password always are, although their keys can
            still have one.

    Raises:
        KeyStoreError: If the file is not a keystore, or if it is corrupt or not supported.
        RuntimeError: If the optional dependencies asn1crypto and pycryptodome are missing.
    """

    def __init__(self, fh: BinaryIO):
        if not HAS_CRYPTO:
            raise RuntimeError("Missing dependencies asn1crypto and pycryptodome")

        fh.seek(0)
        header = fh.read(16)
        with convert_errors("Unable to open keystore"):
            if int.from_bytes(header[:4], "big") in (c_jks.JKS_MAGIC, c_jks.JCEKS_MAGIC):
                self._reader = Jks(fh)
            elif RE_PKCS12.match(header):
                self._reader = Pkcs12(fh)
            else:
                raise KeyStoreError("Not a JKS, JCEKS or PKCS#12 keystore")

        self.type = self._reader.type
        self.version = self._reader.version
        self.decrypted = not self._reader.is_encrypted
        self._password = None

    def __repr__(self) -> str:
        return f"<KeyStore type={self.type} version={self.version} decrypted={self.decrypted}>"

    def decrypt(self, password: str) -> None:
        """Decrypt the keystore, after which its entries use the same password to decrypt their key.

        The certificates of JKS and JCEKS keystores are not encrypted, so these can also be read without a password.

        Args:
            password: The password of the keystore. Keystores without a password accept any password.

        Raises:
            InvalidPasswordError: If the password is incorrect.
            KeyStoreError: If the keystore is corrupt.
        """
        with convert_errors("Unable to decrypt keystore"):
            if not self._reader.verify(password):
                raise InvalidPasswordError("Invalid password")

        self._password = password
        self.decrypted = True

    def entries(self) -> Iterator[Entry]:
        """Iterate over the entries of the keystore.

        Encrypted certificates, which only PKCS#12 keystores have, are skipped until the keystore is decrypted.

        Raises:
            InvalidPasswordError: If the certificates have another password than the keystore.
            KeyStoreError: If the keystore is corrupt.
        """
        with convert_errors("Unable to read keystore"):
            yield from self._reader.entries(self._password)
