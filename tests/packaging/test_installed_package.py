from importlib import import_module
from importlib.metadata import distribution
from importlib.util import find_spec
from pathlib import Path

import pytest

import papilio_security


def test_installed_wheel_exposes_a_typed_package() -> None:
    package = distribution("papilio-security")
    expected = package.locate_file("papilio_security")
    assert isinstance(expected, Path)
    assert Path(papilio_security.__file__).resolve().parent == expected.resolve()
    assert (expected / "py.typed").is_file()


@pytest.mark.parametrize(
    ("module", "dependency", "extra"),
    [
        ("signing.stripe", "stripe", "stripe"),
        ("signing.slack", "slack_sdk", "slack"),
        ("signing.ed", "cryptography", "ed"),
        ("signing.discord", "cryptography", "ed"),
        ("crypto.fernet", "cryptography", "fernet"),
        ("crypto.aead", "cryptography", "aead"),
        ("crypto.xchacha", "nacl", "xchacha"),
        ("crypto.stream", "nacl", "secretstream"),
        ("crypto.hpke", "cryptography", "hpke"),
        ("crypto.ige", "cryptg", "ige"),
        ("crypto.jwe", "joserfc", "jwe"),
        ("crypto.kms", "aws_encryption_sdk", "kms-aws"),
        ("crypto.siv", "cryptography", "siv"),
        ("crypto.wrap", "cryptography", "wrap"),
        ("crypto.vault", "hvac", "kms-vault"),
        ("tokens.jwt", "jwt", "jwt"),
        ("tokens.totp", "pyotp", "totp"),
    ],
)
def test_optional_import_explains_how_to_install(module: str, dependency: str, extra: str) -> None:
    if find_spec(dependency) is not None:
        pytest.skip(f"test the base install without {dependency}")

    with pytest.raises(ModuleNotFoundError, match=rf"papilio-security\[{extra}\]"):
        import_module(f"papilio_security.{module}")
