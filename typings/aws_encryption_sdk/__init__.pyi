from collections.abc import Sequence

from botocore.session import Session

class _MessageHeader:
    encryption_context: dict[str, str]

class StrictAwsKmsMasterKeyProvider:
    def __init__(self, *, key_ids: Sequence[str], botocore_session: Session) -> None: ...

class EncryptionSDKClient:
    def __init__(self, *, max_encrypted_data_keys: int | None = None) -> None: ...
    def encrypt(
        self,
        *,
        source: bytes,
        key_provider: StrictAwsKmsMasterKeyProvider,
        encryption_context: dict[str, str],
    ) -> tuple[bytes, _MessageHeader]: ...
    def decrypt(
        self,
        *,
        source: bytes,
        key_provider: StrictAwsKmsMasterKeyProvider,
    ) -> tuple[bytes, _MessageHeader]: ...
