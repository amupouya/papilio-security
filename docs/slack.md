# Verify Slack requests

Install the optional Slack adapter from the development checkout.

```bash
python -m pip install '.[slack]'
```

Construct `SlackVerifier` once with your app's signing secret. Pass the
unchanged request body and the values of `X-Slack-Request-Timestamp` and
`X-Slack-Signature` to `verify()`. The official SDK computes the expected
signature. Papilio checks the timestamp against a configurable window
before matching the signature. [Slack verification contract](https://docs.slack.dev/authentication/verifying-requests-from-slack/)

Save this as `example.py` and run `python example.py`. The SDK generates
a signature for the local example only. The output is `True`, then `False`
for the changed body.

```python
from slack_sdk.signature import SignatureVerifier

from papilio_security.signing.slack import SlackVerifier

secret = "a local test secret"
body = b"text=hello"
timestamp = "1800000000"
sdk = SignatureVerifier(signing_secret=secret)
signature = sdk.generate_signature(timestamp=timestamp, body=body)

verifier = SlackVerifier(secret, clock=lambda: 1800000000)
print(verifier.verify(body, timestamp=timestamp, signature=signature))
print(verifier.verify(body + b"!", timestamp=timestamp, signature=signature))
```

Use the real clock in production. The recommended default accepts
timestamps up to 300 seconds from your server's time. Use `tolerance` for
a different positive window. After verification, let your app parse the
payload and deduplicate deliveries it already processed.
