# XChaCha20-Poly1305

Use XChaCha20-Poly1305 for independent records when you want authenticated
context and a random nonce without coordinating counters between workers.
Choose the algorithm when defining the storage or protocol format. Its
24-byte nonce is not compatible with `ChaChaBox` and its 12-byte nonce.

Install the extra from the development checkout.

```bash
python -m pip install '.[xchacha]'
```

Save this as `example.py` and run `python example.py`. It prints the recovered
value and then shows that the same ciphertext cannot be opened for another
account.

```python
from papilio_security.crypto.xchacha import CryptoError, XChaChaBox

box = XChaChaBox(XChaChaBox.generate_key())
sealed = box.encrypt(b"example secret", aad=b"account-42")
print(box.decrypt(sealed, aad=b"account-42"))

try:
    box.decrypt(sealed, aad=b"account-99")
except CryptoError:
    print("Context rejected")
```

`XChaChaBox` uses a 32-byte key and generates a new random nonce for each
encryption. If a protocol supplies nonces, pass `nonce_source=...` when
constructing the box. Your callable must return 24 bytes and must never
repeat a nonce under the same key, including across workers and restarts.

Store `sealed.nonce` and `sealed.ciphertext` separately. The ciphertext already
includes the 16-byte authentication tag. Rebuild the value with
`Sealed(nonce=..., ciphertext=...)` on read. Choose the key from trusted
application configuration and derive `aad` from the record the caller is
authorized to access. See the [AEAD guide](aead.md#store-and-read-encrypted-data)
for storage and key rotation considerations.

Authentication failures raise `CryptoError`. For the native ciphertext layout,
see the [libsodium XChaCha20-Poly1305 construction](https://doc.libsodium.org/doc/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction).
