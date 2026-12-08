# Contributing to Papilio Security

## Set up the checkout

Use Python 3.11 through 3.14 and run the commands from the repository root.

```bash
python -m venv .venv
.venv/bin/python -m pip install --upgrade 'pip>=25.1'
.venv/bin/python -m pip install --group dev '.[passwords-bcrypt,passwords-dishka,passwords-django,passwords-werkzeug,stripe,slack,ed,fernet,aead,xchacha,secretstream,hpke,ige,jwe,kms-aws,kms-vault,siv,wrap,jwt,totp]'
```

## Verify a change

```bash
.venv/bin/python -m ruff check .
.venv/bin/python -m ruff format --check .
.venv/bin/pyright --pythonpath .venv/bin/python
.venv/bin/python -I -m pytest
.venv/bin/python -m build
.venv/bin/python -m twine check --strict dist/*
```

CI installs the wheel in a fresh environment outside the checkout on all
supported Python versions. Add tests for observable decisions such as
verification outcomes, compatibility with existing data, tamper rejection,
and key rotation when those features ship. Use disposable test data and keys.

To run the real Vault Transit tests, set `PAPILIO_TEST_VAULT_BINARY` to an
absolute path to a Vault executable. The fixture starts and stops its own
loopback-only dev server and uses temporary keys.

## Audit runtime dependencies

Build the distributions, then audit the base wheel and the resolution
with all published extras.

```bash
.venv/bin/python -m pip install --group audit
.venv/bin/python scripts/audit_deps.py dist/*.whl
```

The script resolves the wheel without installing it. It checks the
resolved third-party versions against the PyPI advisory database and
fails if a dependency cannot be audited or has a known advisory.
CI runs the check on Python 3.11 and 3.14. A clean result applies to
that resolution and its known advisories, not every possible deployment.
