# HPKE

Use HPKE to send an encrypted message to a recipient without sharing a
secret key with the sender. Start with the recipient's trusted public key.
Only the recipient needs the matching private key.

Install the extra from the development checkout.

```bash
python -m pip install '.[hpke]'
```

Save this as `example.py` and run `python example.py`. It prints
`private report`, then `Context rejected`.

```python
from papilio_security.crypto.hpke import HpkeBox, InvalidTag, X25519PrivateKey

recipient = X25519PrivateKey.generate()
public_key = recipient.public_key()
box = HpkeBox(info=b"papilio:exports:v1")

packet = box.encrypt(b"private report", public_key)
print(box.decrypt(packet, recipient).decode())

other_context = HpkeBox(info=b"papilio:exports:v2")
try:
    other_context.decrypt(packet, recipient)
except InvalidTag:
    print("Context rejected")
```

## Use in a protocol

- Share only the public key. Keep private-key storage, key IDs, and rotation
  in your application. HPKE Base mode encrypts to a recipient and detects
  tampering, but does not identify the sender. Anyone with the recipient's
  public key can create a valid message.
- Use the same `info` bytes at both ends. Include a stable protocol or
  purpose identifier and version, and derive the expected value from trusted
  configuration. This adapter does not expose a separate `aad` parameter.
- The packet is the native `enc || ct` bytes from `cryptography`. It does not
  include the suite, key ID, or `info`. Agree how those values are selected
  before storing or transmitting packets. If the protocol sends `enc` and
  `ct` separately, use `KEM.enc_length()` to find their boundary. For example,
  `KEM.X25519.enc_length()` returns the prefix length for the default suite.
- The default uses X25519, HKDF-SHA256, and AES-128-GCM. To use a different
  combination, import `Suite`, `KEM`, `KDF`, and `AEAD` from
  `papilio_security.crypto.hpke` and pass `suite=...` when building the box.
  Both ends must use the same suite, with recipient keys that match its KEM.

[Cryptography's HPKE API](https://cryptography.io/en/51.0.0/hazmat/primitives/hpke/)
· [RFC 9180](https://www.rfc-editor.org/rfc/rfc9180.html)
