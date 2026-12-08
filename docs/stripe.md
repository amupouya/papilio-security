# Verify Stripe webhooks

Install the Stripe adapter and its official SDK from the development checkout.

```bash
python -m pip install '.[stripe]'
```

Use `StripeVerifier` with the original UTF-8 request body and the
`Stripe-Signature` header. The verifier checks the signature and its age
with the SDK without making a network request or parsing the event.
Missing or bad signatures, invalid UTF-8 and stale deliveries return
`False`. [Stripe signature verification](https://docs.stripe.com/webhooks/signature)

## Run an example

Save this as `webhook.py` and run `python webhook.py`. The example uses
the Stripe SDK to generate a test signature. Stripe supplies the signature
in the real request. The script prints `True`, then `False` for the
modified body.

```python
from stripe import WebhookSignature

from papilio_security.signing.stripe import StripeVerifier

secret = "whsec_local_example"
payload = '{"id":"evt_local","type":"payment_intent.succeeded"}'
body = payload.encode("utf-8")
signature = WebhookSignature.generate_signature_header(payload, secret)

verifier = StripeVerifier(secret)
print(verifier.verify(body, signature))
print(verifier.verify(body + b"\n", signature))
```

In production, use your endpoint's signing secret, not a Stripe API key.
Build the verifier at startup. Read the raw body once, before JSON parsing
or re-encoding, and pass the header as received. Only parse or dispatch
an event if verification succeeds. Your app owns the failure response and
deduplication of verified event IDs.

## Adjust the age limit and rotate a secret

The default age limit is the SDK's 300 seconds. Set `tolerance` in positive
seconds for an endpoint that needs another window. Keep this check enabled
and keep the server clock synchronized. The adapter follows Stripe's SDK
semantics for signature age and does not use this as a substitute for
idempotency.

Supply the current signing secret as the first argument. If your application
is transitioning keys, pass the old secret in
`previous_secrets=(old_secret,)` during the overlap. Remove it when retired
or compromised. Each candidate is checked by the SDK.
