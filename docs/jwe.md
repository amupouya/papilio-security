# Compact JWE

Use compact JWE when another service expects a standard encrypted string.
Each message gets a fresh content-encryption key. A separate application
key wraps that key. The result is a five-part, URL-safe string that you can
store or pass directly to another JWE implementation.

Install the extra from the development checkout.

```bash
python -m pip install '.[jwe]'
```

Save this as `example.py` and run `python example.py`. It prints `True`.
The generated key is disposable. Share a persisted wrapping key through
your application's key store when more than one process needs it.

```python
from papilio_security.crypto.jwe import JweBox

key = JweBox.generate_key()
box = JweBox(key)
encrypted = box.encrypt(b"invoice")
print(box.decrypt(encrypted) == b"invoice")
```

## Agree on a profile

- The default uses `A256KW` with a 32-byte wrapping key and `A256GCM` for the
  payload. Set `alg` to `A128KW`, `A192KW`, or `A256KW` and `enc` to
  `A128GCM`, `A192GCM`, or `A256GCM` to match another implementation. Pass the
  same `alg` to `generate_key()` if you need a new wrapping key of that size.
- Set up one box per trusted key and algorithm pair. Reads do not switch
  algorithms based on the input. Malformed, modified, compressed, or
  incompatible inputs and wrong keys raise `InvalidJwe`.
- Use compact JWE for small payloads. The default limit is 48 KiB per
  message. Set `max_size` in bytes at startup on both ends when appropriate.
  Use [Secretstream](stream.md) for chunked files or archives.
- The compact format has authenticated protected headers, but this adapter
  does not accept a separate record-level AAD field. Use [AEAD](aead.md) if
  you need to supply external context. A JWE is encrypted data, not a
  signed authentication token.

[RFC 7516](https://www.rfc-editor.org/rfc/rfc7516.html)
· [Authlib's JWE API](https://jose.authlib.org/en/api/jwe/)
