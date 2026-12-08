from collections.abc import Iterator
from os import environ
from pathlib import Path
from secrets import token_urlsafe
from socket import AF_INET, SOCK_STREAM, socket
from subprocess import STDOUT, Popen, TimeoutExpired
from tempfile import TemporaryFile
from time import sleep

import pytest
from hvac import Client
from hvac.exceptions import InvalidRequest
from requests.exceptions import ConnectionError

from papilio_security.crypto.vault import VaultTransit

_MOUNT = "papilio-transit"


@pytest.fixture(scope="module")
def vault() -> Iterator[Client]:
    path = environ.get("PAPILIO_TEST_VAULT_BINARY")
    if path is None:
        pytest.skip("set PAPILIO_TEST_VAULT_BINARY to run against a disposable Vault")
    binary = Path(path).resolve(strict=True)
    with socket(AF_INET, SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        address: tuple[str, int] = listener.getsockname()
    port = address[1]
    token = token_urlsafe()
    server_env = {key: value for key, value in environ.items() if not key.startswith("VAULT_")}
    server_env["VAULT_DEV_ROOT_TOKEN_ID"] = token
    with TemporaryFile() as log:
        server = Popen(
            [binary, "server", "-dev", f"-dev-listen-address=127.0.0.1:{port}"],
            env=server_env,
            stdout=log,
            stderr=STDOUT,
        )
        client = Client(url=f"http://127.0.0.1:{port}", token=token, timeout=1)
        try:
            for _ in range(100):
                if server.poll() is not None:
                    pytest.fail("The isolated Vault process exited during startup.")
                try:
                    if client.is_authenticated():
                        break
                except ConnectionError:
                    pass
                sleep(0.05)
            else:
                pytest.fail("The isolated Vault instance did not become ready.")

            client.sys.enable_secrets_engine("transit", path=_MOUNT)  # pyright: ignore[reportUnknownMemberType]
            yield client
        finally:
            client.adapter.close()
            server.terminate()
            try:
                server.wait(timeout=5)
            except TimeoutExpired:
                server.kill()
                server.wait()


def test_vault_rewrap_upgrades_ciphertext_without_reading_plaintext(vault: Client) -> None:
    transit = vault.secrets.transit
    transit.create_key("record", derived=True, mount_point=_MOUNT)  # pyright: ignore[reportUnknownMemberType]
    box = VaultTransit(vault, "record", mount_point=_MOUNT)
    context = b"account-42"
    value = b"invoice\x00\xff"

    original = box.encrypt(value, context=context)
    assert original.startswith("vault:v1:")
    with pytest.raises(InvalidRequest):
        box.decrypt(original, context=b"account-99")

    transit.rotate_key("record", mount_point=_MOUNT)  # pyright: ignore[reportUnknownMemberType]
    rotated = box.rewrap(original, context=context)
    assert rotated.startswith("vault:v2:")
    assert box.decrypt(rotated, context=context) == value
    assert box.decrypt(original, context=context) == value


def test_vault_authenticates_associated_data(vault: Client) -> None:
    transit = vault.secrets.transit
    transit.create_key("metadata", mount_point=_MOUNT)  # pyright: ignore[reportUnknownMemberType]
    box = VaultTransit(vault, "metadata", mount_point=_MOUNT)
    ciphertext = box.encrypt(b"invoice", aad=b"account-42")

    assert box.decrypt(ciphertext, aad=b"account-42") == b"invoice"
    with pytest.raises(InvalidRequest):
        box.decrypt(ciphertext, aad=b"account-99")
