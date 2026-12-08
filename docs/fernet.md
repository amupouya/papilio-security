# Encrypt stored values with Fernet

Use `papilio_security.crypto.fernet.FernetBox` when you need to
recover a small stored secret or read existing Fernet ciphertext. The
adapter keeps the native Fernet format and uses the installed
`cryptography` backend.

Install from the development checkout.

```bash
python -m pip install '.[fernet]'
```

## Encrypt and rotate a value

Save this as `example.py` and run `python example.py`. It prints `True`
twice. The generated keys in the example are disposable. In production,
keep keys in the application's key store and load them during startup.

```python
from papilio_security.crypto.fernet import FernetBox

old_key = FernetBox.generate_key()
old_box = FernetBox(old_key)
original = b"example secret"
stored = old_box.encrypt(original)

current_key = FernetBox.generate_key()
box = FernetBox(current_key, previous_keys=(old_key,))
print(box.decrypt(stored) == original)

rotated = box.rotate(stored)
current_only = FernetBox(current_key)
print(current_only.decrypt(rotated) == original)
```

`encrypt()` always writes with the active key. `decrypt()` and `rotate()`
can also read with trusted previous keys. Persist a rotated token before
removing the previous key, and do not retain a compromised key for new use.
The active and previous keys can be supplied as bytes or text. Ciphertext
is returned as bytes. You can also pass a native Fernet token stored as
ASCII text to `decrypt()` or `rotate()`.

## Use an expiry when the workflow calls for it

Use `box.decrypt(token, ttl=300)` to check a maximum age in seconds.
Without a TTL, stored data does not age out. Native `InvalidToken` is
also exported by Papilio for wrong keys, invalid input, tampering and
expiry. Rotation preserves the original timestamp. It does not check or
renew the lifetime, so check the TTL on reads that require it.

Fernet's creation timestamp is visible in the ciphertext format. Use a
separate context-bound AEAD format when a record or tenant ID must be
authenticated along with the encrypted data.
[Native Fernet and key rotation](https://cryptography.io/en/stable/fernet/)
