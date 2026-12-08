# Vault Transit

Use Vault Transit to encrypt with a named key managed by Vault. The
application supplies a configured [hvac client](https://python-hvac.org/en/stable/)
and keeps its normal credential, timeout, and transport settings.

Install the extra from the development checkout.

```bash
python -m pip install '.[kms-vault]'
```

Save this as `example.py`. Set `VAULT_ADDR` and `VAULT_TOKEN`, enable the
Transit engine at `transit`, and make an encryption key named `invoice`
available to the client. Run `python example.py`. It prints `True`.

```python
from os import environ

from hvac import Client

from papilio_security.crypto.vault import VaultTransit

client = Client(url=environ["VAULT_ADDR"], token=environ["VAULT_TOKEN"])
box = VaultTransit(client, "invoice")
ciphertext = box.encrypt(b"invoice")
print(box.decrypt(ciphertext) == b"invoice")
```

- Store the returned `vault:v…` string unchanged. This is native Vault
  ciphertext, not compact JWE or the AWS Envelope format. Each operation is
  synchronous and sends a request to Vault. Encryption and decryption
  send or receive plaintext, respectively.
- Use `mount_point` when the Transit engine is mounted somewhere other
  than `transit`. For a derived key, supply the same `context` bytes for
  encryption, decryption, and rewrapping. Vault generates nonces for current
  key types; the box does not set a nonce.
- Use `aad` on encryption and decryption where the Vault key supports it.
  Supply the same bytes on reads. The native rewrap endpoint does not take
  AAD. Use key derivation context instead if the workflow needs rewrapping.
- After rotating a key in Vault, `box.rewrap(existing_ciphertext)` returns
  ciphertext for the latest key version without sending plaintext back to
  the application. For an explicit target version, pass `key_version`.
  Key policies, rotation, and persistence stay with the application.
- Native Vault errors propagate. `InvalidVaultResponse` means a response
  was missing its expected field or could not be decoded.

[Vault Transit API](https://developer.hashicorp.com/vault/api-docs/secret/transit)
