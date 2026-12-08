# Verify application-defined messages

Use these verifiers when your application defines the message format.
Use a provider adapter for external webhooks. Pass the exact bytes that
the producer authenticated and supply the key and algorithm from your
own trusted configuration, never from the message being verified.

## HMAC

The base install (`python -m pip install papilio-security` from PyPI) supports
HMAC-SHA-256 by default. Select `sha224`, `sha384`, or `sha512` through
`algorithm=` when your format requires it. Pass a full binary digest,
decoding the wire format first if needed.

Save as `mac.py` and run `python mac.py`. The example prints `True`
and `False` using an [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231.html#section-4.2)
test vector. Use a securely generated shared key for real messages.

```python
from papilio_security.signing.hmac import HMACVerifier

key = b"\x0b" * 20
signature = bytes.fromhex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
verifier = HMACVerifier(key)

print(verifier.verify(b"Hi There", signature))
print(verifier.verify(b"Other message", signature))
```

## Ed25519

Install `python -m pip install 'papilio-security[ed]'` from PyPI. The verifier
uses the producer's trusted public key, not its private key. Pass a native
`Ed25519PublicKey` or its raw 32-byte representation. The signature is a
detached binary value, not hex or base64.

Save as `ed.py` and run `python ed.py`. This [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032.html#section-7.1)
example prints `True` for the signed empty message and `False` for the
changed bytes.

```python
from papilio_security.signing.ed import Ed25519Verifier

key = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
signature = bytes.fromhex(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)
verifier = Ed25519Verifier(key)

print(verifier.verify(b"", signature))
print(verifier.verify(b"changed", signature))
```

A matching signature does not tell you whether the message is fresh or
may execute a particular action. Keep those rules in your message
protocol and application.
