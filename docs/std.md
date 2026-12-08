# Verify Standard Webhooks and GitLab deliveries

Use `StandardWebhookVerifier` for the symmetric `v1` signature defined by
Standard Webhooks. The same verifier works with GitLab signing tokens because
GitLab sends this format. Install the base package from the development
package with `python -m pip install papilio-security`.

[Standard Webhooks specification](https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md)
· [GitLab signing tokens](https://docs.gitlab.com/user/project/integrations/webhooks/#signing-tokens)

## Verify a delivery

Save this as `webhook.py` and run `python webhook.py`. It prints `True`, then
`False` after changing the body. The fixed clock is for the demo only.

```python
from papilio_security.signing.std import StandardWebhookVerifier

verifier = StandardWebhookVerifier(bytes(range(32)), clock=lambda: 1800000001)
body = b'{"object_kind":"push"}'
message_id = "gitlab-demo"
timestamp = "1800000000"
signature = "v1,izhcNR+Gu379F+6cMluiK+CO77g9FTvPy75wFdpDsWE="

print(verifier.verify(body, message_id=message_id, timestamp=timestamp, signature=signature))
print(verifier.verify(body + b" ", message_id=message_id, timestamp=timestamp, signature=signature))
```

Create one verifier per endpoint at startup. Pass the original request body
and the three signed header values as shown below. The verifier returns
`False` for missing or malformed inputs, bad signatures, and timestamps
outside the allowed window. The verifier does not parse the payload.

```python
valid = verifier.verify(
    raw_body,
    message_id=request.headers.get("webhook-id"),
    timestamp=request.headers.get("webhook-timestamp"),
    signature=request.headers.get("webhook-signature"),
)
```

Apply your server's header and body limits before verification. Parse and
dispatch the event only after verification. The timestamp window limits how
long a message can be replayed. Keep idempotency in the application and use
the verified message ID to recognize deliveries already processed.

## Freshness and key rotation

Supply the producer's `whsec_` token, or the decoded key as 24–64 bytes.
The default time window is 300 seconds in either direction. Set `tolerance`
in seconds to suit your endpoint. Use the default system clock in production
or supply a trusted clock at startup.

When rotating a secret, supply the replacement as the primary key and pass
the old one in `previous_secrets=(old_secret,)` during the overlap. Remove a
retired or compromised key from the accepted set. Every delivery must match
at least one configured key. Space-separated signatures are handled by the
verifier.

## Configure GitLab

In the GitLab webhook settings, generate a **Signing token** and configure
it as the verifier's secret. GitLab generally supports signing tokens from
19.1. Use the same signed headers and raw body shown above. The legacy
`X-Gitlab-Token` header is a shared credential, not an authenticated message
body. This verifier never falls back to it after rejecting a signature.
