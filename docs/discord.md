# Verify Discord interactions

Install the Ed25519 extra from the development checkout.

```bash
python -m pip install '.[ed]'
```

Configure `DiscordVerifier` with the public key from your Discord app. A
hex string from the Developer Portal, a raw 32-byte key, or a native
`Ed25519PublicKey` works. Supply the original body and the values of
`X-Signature-Timestamp` and `X-Signature-Ed25519`. The signature covers
the timestamp followed by the body. [Discord verification contract](https://docs.discord.com/developers/interactions/overview#validating-security-request-headers)

Save this as `example.py` and run `python example.py`. The temporary key
and fixed clock are only for the example. It prints `True` for the
original body and `False` after modification.

```python
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from papilio_security.signing.discord import DiscordVerifier

private_key = Ed25519PrivateKey.generate()
timestamp = "1800000000"
body = b'{"type":1}'
signed = timestamp.encode("ascii") + body
signature = private_key.sign(signed).hex()

public_key = private_key.public_key()
verifier = DiscordVerifier(public_key, clock=lambda: 1800000000)
print(verifier.verify(body, timestamp=timestamp, signature=signature))
print(verifier.verify(body + b" ", timestamp=timestamp, signature=signature))
```

The adapter defaults to a 300-second timestamp window in either direction.
Use a positive `tolerance` to configure another window. Keep processing
`PING` and other interactions in your application, after verification.
