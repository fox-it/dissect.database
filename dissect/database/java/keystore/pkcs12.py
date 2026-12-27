from __future__ import annotations

from functools import cached_property
from typing import TYPE_CHECKING, BinaryIO

from asn1crypto import pkcs12, x509
from dissect.util.ts import from_unix_ms

from dissect.database.java.keystore.crypto import calculate_mac, decrypt
from dissect.database.java.keystore.entry import Certificate, Entry
from dissect.database.java.keystore.exception import InvalidPasswordError, KeyStoreError

if TYPE_CHECKING:
    from collections.abc import Iterator
    from datetime import datetime


class Pkcs12:
    """Reader of PKCS#12 keystores, the default format since Java 9.

    References:
        - https://datatracker.ietf.org/doc/html/rfc7292
        - https://github.com/openjdk/jdk/blob/jdk-27-ga/src/java.base/share/classes/sun/security/pkcs12/PKCS12KeyStore.java
    """

    type = "PKCS12"

    def __init__(self, fh: BinaryIO):
        fh.seek(0)
        self.pfx = pkcs12.Pfx.load(fh.read())
        self.version = int(self.pfx["version"])

        auth_safe = self.pfx["auth_safe"]
        if (content_type := auth_safe["content_type"].native) != "data":
            raise KeyStoreError(f"Unsupported content type: {content_type}")
        self.auth_safe = auth_safe["content"].native

        self.is_encrypted = bool(self.pfx["mac_data"]) or any(
            content["content_type"].native == "encrypted_data" for content in self.pfx.authenticated_safe
        )

    def verify(self, password: str) -> bool:
        if mac_data := self.pfx["mac_data"]:
            return calculate_mac(mac_data, self.auth_safe, password) == mac_data["mac"]["digest"].native

        # Without a MAC, only encrypted certificates can tell whether the password is correct
        try:
            for _ in self._bags(password):
                pass
        except InvalidPasswordError:
            return False
        return True

    def entries(self, password: str | None = None) -> Iterator[Entry]:
        bags = list(self._bags(password))
        certificates = [bag for bag in bags if bag.type == "cert_bag"]

        seen = set()
        for bag in bags:
            if bag.type == "pkcs8_shrouded_key_bag":
                chain = [issuer.certificate for issuer in _find_chain(bag, certificates)]
                seen.update(chain)
                yield Entry("private key", bag.alias, bag.creation_date, chain, bag.value.untag().dump(), password)
            elif bag.type == "secret_bag":
                encrypted_key = bag.value["secret_value"].native
                yield Entry("secret key", bag.alias, bag.creation_date, [], encrypted_key, password)
            elif bag.type == "cert_bag" and bag.is_trusted:
                seen.add(bag.certificate)
                yield Entry("trusted certificate", bag.alias, None, [bag.certificate])

        # Java ignores certificates that are neither trusted nor part of a certificate chain
        for bag in certificates:
            if bag.certificate not in seen:
                seen.add(bag.certificate)
                yield Entry("certificate", bag.alias, None, [bag.certificate])

    def _bags(self, password: str | None) -> Iterator[Bag]:
        """Iterate over the keys and certificates, except encrypted certificates if there is no password."""
        for content in self.pfx.authenticated_safe:
            content_type = content["content_type"].native
            if content_type == "data":
                data = content["content"].native
            elif content_type == "encrypted_data":
                if password is None:
                    continue
                info = content["content"]["encrypted_content_info"]
                data = decrypt(info["content_encryption_algorithm"], info["encrypted_content"].native, password)
            else:
                raise KeyStoreError(f"Unsupported content type: {content_type}")

            yield from map(Bag, pkcs12.SafeContents.load(data))


class Bag:
    """A key or certificate in a PKCS#12 keystore, with its attributes."""

    def __init__(self, bag: pkcs12.SafeBag):
        self.type = bag["bag_id"].native
        self.value = bag["bag_value"]

        attributes = {attribute["type"].native: attribute["values"].native for attribute in bag["bag_attributes"]}
        self.alias = next(iter(attributes.get("friendly_name", [])), None)
        self.key_id = next(iter(attributes.get("local_key_id", [])), None)
        self.is_trusted = "trusted_key_usage" in attributes

    @cached_property
    def certificate(self) -> Certificate:
        return Certificate("X.509", bytes(self.value["cert_value"]))

    @cached_property
    def x509_certificate(self) -> x509.Certificate:
        return x509.Certificate.load(self.certificate.data)

    @property
    def creation_date(self) -> datetime | None:
        # Java uses the creation date of a key as the identifier that links the key to its certificate
        if self.key_id and self.key_id.startswith(b"Time "):
            return from_unix_ms(int(self.key_id[5:]))
        return None


def _find_chain(key: Bag, certificates: list[Bag]) -> list[Bag]:
    """Find the certificate of a private key, followed by its issuers, in the same way as Java."""

    def match(bag: Bag) -> tuple[bool, bool]:
        return (
            None not in (key.key_id, bag.key_id) and key.key_id == bag.key_id,
            None not in (key.alias, bag.alias) and key.alias.lower() == bag.alias.lower(),
        )

    # The identifier is more important than the alias
    bag = max((bag for bag in certificates if not bag.is_trusted), key=match, default=None)
    if bag is None or not any(match(bag)):
        return []

    chain = []
    while bag is not None and bag not in chain:
        chain.append(bag)
        certificate = bag.x509_certificate
        if certificate.self_issued:
            break
        bag = next((bag for bag in certificates if _is_issuer(bag.x509_certificate, certificate)), None)
    return chain


def _is_issuer(issuer: x509.Certificate, certificate: x509.Certificate) -> bool:
    """Compare the names, and also the key identifiers if both certificates have one."""
    if issuer.subject != certificate.issuer:
        return False
    key_ids = issuer.key_identifier, certificate.authority_key_identifier
    return None in key_ids or key_ids[0] == key_ids[1]
