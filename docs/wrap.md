# AES key wrapping

Use AES-KW or AES-KWP to protect cryptographic key material without
constructing a JWE message or depending on a cloud KMS. Keep the wrapping
key separate from the wrapped bytes.

Install the extra from the development checkout.

```bash
python -m pip install '.[wrap]'
```

Save this as `example.py` and run `python example.py`. It prints `True`.
The generated keys are disposable. Use your application's trusted key
store for a wrapping key that must survive a restart.

```python
from secrets import token_bytes

from papilio_security.crypto.wrap import AesKeyWrap

wrapping_key = AesKeyWrap.generate_key()
material = token_bytes(32)
box = AesKeyWrap(wrapping_key)
wrapped = box.wrap(material)
print(box.unwrap(wrapped) == material)
```

The default AES-KW format wraps key material of at least 16 bytes whose
length is a multiple of eight. Construct `AesKeyWrap(wrapping_key, padded=True)`
for AES-KWP, which accepts other non-empty lengths. Both formats accept
16-, 24-, or 32-byte wrapping keys. The formats are distinct and never fall
back to one another on reads. The application stores the format and the
wrapping key identifier separately if it manages more than one profile.

Invalid lengths on writes raise `ValueError`. Failed unwrapping, including
modified key material and wrong wrapping keys, raises native `InvalidUnwrap`.
These formats do not encrypt arbitrary application messages or bind a
record-specific context. Use [authenticated encryption](aead.md) for that.

[RFC 3394](https://www.rfc-editor.org/rfc/rfc3394)
· [RFC 5649](https://www.rfc-editor.org/rfc/rfc5649)
