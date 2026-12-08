"""AWS KMS envelope encryption in the native AWS Encryption SDK format."""

from re import compile

try:
    from aws_encryption_sdk import EncryptionSDKClient, StrictAwsKmsMasterKeyProvider
    from aws_encryption_sdk.exceptions import AWSEncryptionSDKClientError as AwsEncryptionError
    from botocore.session import Session
except ModuleNotFoundError as error:
    if error.name != "aws_encryption_sdk":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[kms-aws]' to use AWS KMS encryption.",
        name=error.name,
    ) from error

__all__ = ["AwsEncryptionError", "AwsKmsBox", "InvalidContext"]

_KEY_ARN = compile(r"arn:[^:]+:kms:[^:]+:[0-9]{12}:key/[^:/]+")


class InvalidContext(ValueError):
    """The authenticated AWS encryption context does not match the caller's context."""


class AwsKmsBox:
    """Write with one KMS key and read with explicitly trusted keys."""

    def __init__(
        self,
        key_arn: str,
        *,
        previous_key_arns: tuple[str, ...] = (),
        session: Session | None = None,
    ) -> None:
        key_arns = tuple(dict.fromkeys((key_arn, *previous_key_arns)))
        if any(_KEY_ARN.fullmatch(arn) is None for arn in key_arns):
            raise ValueError("Provide full KMS key ARNs, not key IDs or aliases.")
        if session is None:
            session = Session()

        writer = StrictAwsKmsMasterKeyProvider(key_ids=(key_arn,), botocore_session=session)
        reader = writer
        if len(key_arns) > 1:
            reader = StrictAwsKmsMasterKeyProvider(key_ids=key_arns, botocore_session=session)

        self._client = EncryptionSDKClient(max_encrypted_data_keys=1)
        self._writer = writer
        self._reader = reader

    def encrypt(self, value: bytes, *, context: dict[str, str] | None = None) -> bytes:
        """Return a native AWS Encryption SDK message."""
        ciphertext, _ = self._client.encrypt(
            source=value,
            key_provider=self._writer,
            encryption_context=context if context is not None else {},
        )
        return ciphertext

    def decrypt(self, ciphertext: bytes, *, context: dict[str, str] | None = None) -> bytes:
        """Open an authenticated message and verify all supplied context fields."""
        value, header = self._client.decrypt(source=ciphertext, key_provider=self._reader)
        if context is not None and not context.items() <= header.encryption_context.items():
            raise InvalidContext("AWS encryption context does not match.")
        return value
