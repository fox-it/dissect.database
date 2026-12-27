from __future__ import annotations

import contextlib
from io import BytesIO
from typing import TYPE_CHECKING, ClassVar, Literal, NamedTuple

from asn1crypto import algos, core, keys
from dissect.util.serialization.java.stream import JavaClassDesc, ObjectInputStream

from dissect.database.java.keystore.crypto import STREAM_MAGIC, decrypt
from dissect.database.java.keystore.exception import KeyStoreError, convert_errors

if TYPE_CHECKING:
    from datetime import datetime

# The names of the key algorithms in Java:
# https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/sun/security/util/KnownOIDs.java
ALGORITHMS = {
    # Private keys
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.3.1": "DiffieHellman",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.110": "X25519",
    "1.3.101.111": "X448",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
    "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87",
    "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768",
    "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
    # Secret keys
    "2.16.840.1.101.3.4.1": "AES",
    "1.3.14.3.2.7": "DES",
    "1.3.14.3.2.17": "DESede",
    "1.2.840.113549.3.2": "RC2",
    "1.2.840.113549.3.4": "ARCFOUR",
    "1.2.840.113549.2.7": "HmacSHA1",
    "1.2.840.113549.2.8": "HmacSHA224",
    "1.2.840.113549.2.9": "HmacSHA256",
    "1.2.840.113549.2.10": "HmacSHA384",
    "1.2.840.113549.2.11": "HmacSHA512",
    "1.2.840.113549.2.12": "HmacSHA512/224",
    "1.2.840.113549.2.13": "HmacSHA512/256",
    "2.16.840.1.101.3.4.2.13": "HmacSHA3-224",
    "2.16.840.1.101.3.4.2.14": "HmacSHA3-256",
    "2.16.840.1.101.3.4.2.15": "HmacSHA3-384",
    "2.16.840.1.101.3.4.2.16": "HmacSHA3-512",
    # Passwords
    "1.2.840.113549.1.5.3": "PBEWithMD5AndDES",
    "1.2.840.113549.1.5.13": "PBES2",
    "1.2.840.113549.1.12.1.1": "PBEWithSHA1AndRC4_128",
    "1.2.840.113549.1.12.1.2": "PBEWithSHA1AndRC4_40",
    "1.2.840.113549.1.12.1.3": "PBEWithSHA1AndDESede",
    "1.2.840.113549.1.12.1.5": "PBEWithSHA1AndRC2_128",
    "1.2.840.113549.1.12.1.6": "PBEWithSHA1AndRC2_40",
}

# The classes of serialized secret keys, with the field that has the key
KEY_FIELDS = {
    "java.security.KeyRep": "encoded",
    "javax.crypto.spec.SecretKeySpec": "key",
}


class KeyInfo(core.Sequence):
    """``PrivateKeyInfo`` of PKCS#8, but for any algorithm, as Java also stores secret keys in it."""

    _fields: ClassVar = [
        ("version", core.Integer),
        ("algorithm", algos.AlgorithmIdentifier),
        ("key", core.OctetString),
    ]


class Certificate(NamedTuple):
    """A certificate in a Java keystore."""

    type: str
    """The type of the certificate, usually ``X.509``."""
    data: bytes
    """The encoded certificate, which is DER for ``X.509``."""


class Key(NamedTuple):
    """A decrypted key of a Java keystore."""

    algorithm: str
    """The name of the algorithm in Java, such as ``RSA`` or ``AES``."""
    data: bytes
    """A private key as DER encoded ``PrivateKeyInfo`` of PKCS#8, or the bytes of a secret key."""


class Entry:
    """An entry of a Java keystore.

    Args:
        type: The type of the entry. Java ignores entries of the type ``certificate``, which are certificates that are
            neither trusted nor part of a certificate chain.
        alias: The name of the entry, if it has one.
        creation_date: The date that the entry was created, if the keystore has it and it is valid.
        certificates: The certificate of the entry, or the certificate chain of a private key.
        encrypted_key: The key of the entry, if it has one, as DER encoded ``EncryptedPrivateKeyInfo`` of PKCS#8.
        password: The password of the keystore, which is tried when the key is accessed for the first time.
    """

    def __init__(
        self,
        type: Literal["private key", "secret key", "trusted certificate", "certificate"],
        alias: str | None,
        creation_date: datetime | None,
        certificates: list[Certificate],
        encrypted_key: bytes | None = None,
        password: str | None = None,
    ):
        self.type = type
        self.alias = alias
        self.creation_date = creation_date
        self.certificates = certificates
        self.encrypted_key = encrypted_key
        self._password = password
        self._key = None

    def __repr__(self) -> str:
        return f"<Entry type={self.type!r} alias={self.alias!r} creation_date={self.creation_date}>"

    @property
    def is_key(self) -> bool:
        """Whether the entry has a private or secret key."""
        return self.encrypted_key is not None

    @property
    def key(self) -> Key | None:
        """The key of the entry, or ``None`` if the entry has no key or is not decrypted.

        The key is decrypted when it is accessed for the first time, if it has the same password as the keystore.
        """
        if self._key is None and self._password is not None:
            # Deriving a key from a password is slow, so only try this once
            password, self._password = self._password, None
            with contextlib.suppress(KeyStoreError):
                self.decrypt(password)
        return self._key

    @property
    def decrypted(self) -> bool:
        """Whether the key of the entry is decrypted. Entries without a key always are.

        If this is ``False`` for an entry of a decrypted keystore, then the key has another password.
        """
        return not self.is_key or self.key is not None

    def decrypt(self, password: str) -> None:
        """Decrypt the key of the entry, which is only needed if it has another password than the keystore.

        Args:
            password: The password of the key. Entries without a key accept any password.

        Raises:
            InvalidPasswordError: If the password is incorrect.
            KeyStoreError: If the key is corrupt or not supported.
        """
        if self.encrypted_key is None:
            return

        with convert_errors("Unable to decrypt key"):
            info = keys.EncryptedPrivateKeyInfo.load(self.encrypted_key)
            data = decrypt(info["encryption_algorithm"], info["encrypted_data"].native, password)
            self._key = _parse_object(data) if data.startswith(STREAM_MAGIC) else _parse_key_info(data, self.type)


def _parse_key_info(data: bytes, type: str) -> Key:
    info = KeyInfo.load(data)
    oid = info["algorithm"]["algorithm"].dotted
    key = info["key"].native
    return Key(ALGORITHMS.get(oid, oid), data if type == "private key" else key)


def _parse_object(data: bytes) -> Key:
    """Parse a secret key of a JCEKS keystore, which is a serialized object."""
    # Without its type code, the object is read as the description of its class, which comes first
    class_desc = ObjectInputStream(BytesIO(data[:4] + data[5:])).read_object()
    if not isinstance(class_desc, JavaClassDesc):
        raise KeyStoreError("Secret key is not a Java object")

    if (field := KEY_FIELDS.get(class_desc.name)) is None:
        # A class of the application itself, which can have its own format. An example is the metadata of keys in
        # keystores of Hadoop:
        # https://github.com/apache/hadoop/blob/rel/release-3.4.1/hadoop-common-project/hadoop-common/src/main/java/org/apache/hadoop/crypto/key/JavaKeyStoreProvider.java
        return Key(class_desc.name, data)

    obj = ObjectInputStream(BytesIO(data)).read_object()
    return Key(obj["algorithm"], obj[field])
