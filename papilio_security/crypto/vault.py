"""Use Vault Transit with an application-owned hvac client."""

from base64 import b64decode, b64encode
from collections.abc import Mapping
from typing import Protocol, TypeGuard

try:
    from hvac import Client
except ModuleNotFoundError as error:
    if error.name != "hvac":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[kms-vault]' to use Vault Transit.",
        name=error.name,
    ) from error

__all__ = ["InvalidVaultResponse", "VaultTransit"]


class InvalidVaultResponse(ValueError):
    """Vault returned an unexpected Transit response."""


class _Transit(Protocol):
    """The subset of hvac's untyped endpoints used here."""

    def encrypt_data(
        self,
        *,
        name: str,
        plaintext: str | None,
        context: str | None,
        associated_data: str | None,
        key_version: int | None,
        mount_point: str,
    ) -> object: ...

    def decrypt_data(
        self,
        *,
        name: str,
        ciphertext: str,
        context: str | None,
        associated_data: str | None,
        mount_point: str,
    ) -> object: ...

    def rewrap_data(
        self,
        *,
        name: str,
        ciphertext: str,
        context: str | None,
        key_version: int | None,
        mount_point: str,
    ) -> object: ...


def _encoded(value: bytes | None) -> str | None:
    if value is None:
        return None
    encoded = b64encode(value)
    return encoded.decode("ascii")


def _is_mapping(value: object) -> TypeGuard[Mapping[object, object]]:
    return isinstance(value, Mapping)


def _field(response: object, name: str) -> str:
    if _is_mapping(response):
        data = response.get("data")
        if _is_mapping(data):
            value = data.get(name)
            if isinstance(value, str):
                return value
    raise InvalidVaultResponse("Vault Transit did not return the expected data field.")


class VaultTransit:
    """Use a named Vault Transit key without managing the client or keys."""

    def __init__(self, client: Client, key_name: str, *, mount_point: str = "transit") -> None:
        self._transit: _Transit = client.secrets.transit
        self._key_name = key_name
        self._mount_point = mount_point

    def encrypt(
        self,
        value: bytes,
        *,
        context: bytes | None = None,
        aad: bytes | None = None,
        key_version: int | None = None,
    ) -> str:
        """Encrypt bytes to native Vault Transit ciphertext."""
        plaintext = _encoded(value)
        key_context = _encoded(context)
        associated_data = _encoded(aad)
        response = self._transit.encrypt_data(
            name=self._key_name,
            plaintext=plaintext,
            context=key_context,
            associated_data=associated_data,
            key_version=key_version,
            mount_point=self._mount_point,
        )
        return _field(response, "ciphertext")

    def decrypt(
        self,
        ciphertext: str,
        *,
        context: bytes | None = None,
        aad: bytes | None = None,
    ) -> bytes:
        """Ask Vault to authenticate and decrypt a native Transit ciphertext."""
        key_context = _encoded(context)
        associated_data = _encoded(aad)
        response = self._transit.decrypt_data(
            name=self._key_name,
            ciphertext=ciphertext,
            context=key_context,
            associated_data=associated_data,
            mount_point=self._mount_point,
        )
        plaintext = _field(response, "plaintext")
        try:
            return b64decode(plaintext, validate=True)
        except ValueError:
            raise InvalidVaultResponse("Invalid Vault Transit plaintext encoding.") from None

    def rewrap(
        self,
        ciphertext: str,
        *,
        context: bytes | None = None,
        key_version: int | None = None,
    ) -> str:
        """Rotate a Transit ciphertext without returning plaintext to the caller."""
        key_context = _encoded(context)
        response = self._transit.rewrap_data(
            name=self._key_name,
            ciphertext=ciphertext,
            context=key_context,
            key_version=key_version,
            mount_point=self._mount_point,
        )
        return _field(response, "ciphertext")
