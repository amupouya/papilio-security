"""Verify Stripe-Signature headers using the official Stripe SDK."""

try:
    from stripe import SignatureVerificationError, Webhook, WebhookSignature
except ModuleNotFoundError as error:
    if error.name != "stripe":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[stripe]' to verify Stripe webhooks.",
        name=error.name,
    ) from error

__all__ = ["StripeVerifier"]


class StripeVerifier:
    """Verify raw Stripe webhook payloads for configured signing secrets."""

    def __init__(
        self,
        secret: str,
        *,
        previous_secrets: tuple[str, ...] = (),
        tolerance: int = Webhook.DEFAULT_TOLERANCE,
    ) -> None:
        secrets = (secret, *previous_secrets)
        if any(not key.strip() for key in secrets):
            raise ValueError("Stripe webhook signing secrets must not be empty.")
        if tolerance <= 0:
            raise ValueError("Stripe webhook tolerance must be positive.")
        self._secrets = secrets
        self._tolerance = tolerance

    def verify(self, body: bytes, signature: str | None) -> bool:
        """Check the signature and its age without parsing the event."""
        if not signature:
            return False

        for secret in self._secrets:
            try:
                # Stripe's tolerance parameter is not annotated.
                return WebhookSignature.verify_header(  # pyright: ignore[reportUnknownMemberType]
                    body, signature, secret, self._tolerance
                )
            except SignatureVerificationError:
                continue
            except UnicodeError:
                return False
        return False
