# Authenticated encryption

Use AES-GCM, AES-GCM-SIV, or ChaCha20-Poly1305 when encrypted data must also belong
to a specific record, tenant, or field. All authenticate optional associated data
(`aad`) without encrypting it.

Install the extra from the development checkout.

```bash
python -m pip install '.[aead]'
```

## AES-GCM

Save this example as `example.py` and run `python example.py`. It prints
`True` for the expected record and `False` when the context does not match.

```python
from papilio_security.crypto.aead import AesGcmBox, InvalidTag

box = AesGcmBox(AesGcmBox.generate_key())
sealed = box.encrypt(b"example secret", aad=b"account-42")
print(box.decrypt(sealed, aad=b"account-42") == b"example secret")

try:
    box.decrypt(sealed, aad=b"account-99")
except InvalidTag:
    print(False)
```

`AesGcmBox` draws a random 12-byte nonce for each encryption. Use
`AesGcmBox(key, nonce_source=...)` to supply a unique nonce source instead.
With random nonces, plan key usage and rotation across all workers sharing
that key. The key generator defaults to 256 bits and accepts 128 or 192 bits.

## AES-GCM-SIV

Choose AES-GCM-SIV when accidental nonce reuse is a concern. It limits the
damage compared with AES-GCM, but repeated nonces can still reveal repeated
inputs. Continue to use fresh nonces.

Save this as `example.py` and run `python example.py`. It prints `True`.

```python
from papilio_security.crypto.aead import AesGcmSivBox

key = AesGcmSivBox.generate_key()
box = AesGcmSivBox(key)
sealed = box.encrypt(b"invoice", aad=b"billing")
print(box.decrypt(sealed, aad=b"billing") == b"invoice")
```

By default the box generates a random 12-byte nonce per encryption. Supply
`nonce_source` to use your own unique 12-byte values. Use 128- or 256-bit keys
for [RFC 8452](https://www.rfc-editor.org/rfc/rfc8452.html) interoperability.
The native backend also accepts 192-bit keys, which that RFC does not specify.

AES-GCM-SIV and AES-GCM use the same `Sealed` fields but are not interchangeable
on reads. Select the matching algorithm when reading persisted data. If the
OpenSSL backend does not support AES-GCM-SIV, constructing the box raises
`UnsupportedAlgorithm`.

## ChaCha20-Poly1305

This example prints `True`. The counter is safe only for this example with
a fresh key and one sequential process. With a persistent or shared key,
your source must never repeat a nonce across workers or restarts.

```python
from itertools import count

from papilio_security.crypto.aead import ChaChaBox

sequence = count()


def next_nonce() -> bytes:
    return next(sequence).to_bytes(12, "big")


box = ChaChaBox(ChaChaBox.generate_key(), nonce_source=next_nonce)
sealed = box.encrypt(b"example secret", aad=b"account-42")
print(box.decrypt(sealed, aad=b"account-42") == b"example secret")
```

## Store and read encrypted data

Store `sealed.nonce` and `sealed.ciphertext` separately and reconstruct them
with `Sealed(nonce=..., ciphertext=...)` on read. The ciphertext already
includes the native authentication tag. Keep the key outside the record. If
you rotate keys, store a key ID separately and resolve it against trusted keys.

Derive AAD from the record or tenant the caller is authorized to access.
Use a stable, unambiguous encoding, especially when combining multiple
fields. Do not select the expected context from the ciphertext. An incorrect
key, nonce, ciphertext, or AAD results in `InvalidTag`.

See the [native AEAD documentation](https://cryptography.io/en/stable/hazmat/primitives/aead/)
and the [ChaCha20-Poly1305 specification](https://www.rfc-editor.org/rfc/rfc8439.html).
