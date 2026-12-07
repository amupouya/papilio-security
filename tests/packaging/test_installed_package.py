from importlib.metadata import distribution
from pathlib import Path

import papilio_security


def test_installed_wheel_exposes_a_typed_package() -> None:
    package = distribution("papilio-security")
    expected = package.locate_file("papilio_security")
    assert isinstance(expected, Path)
    assert Path(papilio_security.__file__).resolve().parent == expected.resolve()
    assert (expected / "py.typed").is_file()
