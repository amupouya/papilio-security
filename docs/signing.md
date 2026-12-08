# Verify GitHub webhook signatures

For the signed delivery ID and timestamp used by GitLab and other producers,
see [Standard Webhooks](std.md). For Stripe events, use the
[Stripe adapter](stripe.md). See the [verification index](README.md#signature-verification)
for other providers and application-defined messages.

Use `papilio_security.signing.gh.GitHubVerifier` with the original request
body and the value of the `X-Hub-Signature-256` header. The verifier is part
of the base package. It does not import an HTTP framework or read settings
for you. [GitHub webhook validation](https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries)

From the development checkout, install it with `python -m pip install .`.
Save this example as `webhook.py` and run `python webhook.py`. It uses
GitHub's published test values and prints `True`, then `False` for the
modified body.

```python
from papilio_security.signing.gh import GitHubVerifier

verifier = GitHubVerifier("It's a Secret to Everybody")
header = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"

print(verifier.verify(b"Hello, World!", header))
print(verifier.verify(b"Hello, world!", header))
```

In an application, construct one verifier per webhook secret at startup.
Pass a string from your settings or bytes from your own key source. An
empty or invalid text secret raises `ValueError` without echoing the secret.
Different endpoints can use different secrets.

Read the raw body once, before parsing or re-encoding it. Pass the signature
header value, or `None` if missing. A malformed header, a wrong secret, or
a changed body returns `False`. Use the same public failure response for
those cases. Your request handler controls how much input it reads and
when to parse or dispatch the event.

The signature authenticates the body, not delivery metadata such as
`X-GitHub-Delivery`. It does not prove that the message is fresh. Keep
deduplication and idempotent event processing in the application and do
not treat an unsigned header as a replay guarantee.
