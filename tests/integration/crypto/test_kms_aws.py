from unittest.mock import patch

import pytest
from aws_encryption_sdk import EncryptionSDKClient, StrictAwsKmsMasterKeyProvider
from botocore.session import Session
from botocore.stub import ANY, Stubber

from papilio_security.crypto.kms import AwsEncryptionError, AwsKmsBox, InvalidContext

_ARN = "arn:aws:kms:us-east-1:111122223333:key/12345678-1234-1234-1234-123456789012"
_PREVIOUS = "arn:aws:kms:us-east-1:111122223333:key/87654321-1234-1234-1234-123456789012"
_VALUE = b"example for AWS KMS"
_CONTEXT = {"purpose": "invoice"}
_DATA_KEY = bytes(range(32))
_WRAPPED = b"test KMS ciphertext"


@pytest.fixture
def kms() -> tuple[Session, Stubber]:
    session = Session()
    session.set_config_variable("region", "us-east-1")
    session.set_credentials("testing", "testing")
    client = session.create_client("kms")
    return session, Stubber(client)


def _generate_key(stub: Stubber, arn: str) -> None:
    stub.add_response(
        "generate_data_key",
        {"KeyId": arn, "Plaintext": _DATA_KEY, "CiphertextBlob": _WRAPPED},
        {"KeyId": arn, "NumberOfBytes": 32, "EncryptionContext": ANY},
    )


def _decrypt_key(stub: Stubber, arn: str) -> None:
    stub.add_response(
        "decrypt",
        {"KeyId": arn, "Plaintext": _DATA_KEY},
        {"KeyId": arn, "CiphertextBlob": _WRAPPED, "EncryptionContext": ANY},
    )


def test_uses_native_message_and_validates_context(kms: tuple[Session, Stubber]) -> None:
    session, stub = kms
    with stub, patch.object(session, "create_client", return_value=stub.client):
        box = AwsKmsBox(_ARN, session=session)
        provider = StrictAwsKmsMasterKeyProvider(key_ids=(_ARN,), botocore_session=session)
        sdk = EncryptionSDKClient()

        _generate_key(stub, _ARN)
        ciphertext = box.encrypt(_VALUE, context=_CONTEXT)
        _decrypt_key(stub, _ARN)
        native_value, header = sdk.decrypt(source=ciphertext, key_provider=provider)
        assert native_value == _VALUE
        assert header.encryption_context["purpose"] == "invoice"

        _generate_key(stub, _ARN)
        native, _ = sdk.encrypt(source=_VALUE, key_provider=provider, encryption_context=_CONTEXT)
        _decrypt_key(stub, _ARN)
        assert box.decrypt(native, context=_CONTEXT) == _VALUE

        _decrypt_key(stub, _ARN)
        with pytest.raises(InvalidContext):
            box.decrypt(native, context={"purpose": "other"})
        stub.assert_no_pending_responses()


def test_rotation_only_uses_previous_keys_on_reads(kms: tuple[Session, Stubber]) -> None:
    session, stub = kms
    with stub, patch.object(session, "create_client", return_value=stub.client):
        previous = AwsKmsBox(_PREVIOUS, session=session)
        active = AwsKmsBox(_ARN, previous_key_arns=(_PREVIOUS,), session=session)
        active_only = AwsKmsBox(_ARN, session=session)

        _generate_key(stub, _PREVIOUS)
        older_ciphertext = previous.encrypt(_VALUE, context=_CONTEXT)
        _decrypt_key(stub, _PREVIOUS)
        assert active.decrypt(older_ciphertext, context=_CONTEXT) == _VALUE
        with pytest.raises(AwsEncryptionError):
            active_only.decrypt(older_ciphertext, context=_CONTEXT)

        _generate_key(stub, _ARN)
        new_ciphertext = active.encrypt(_VALUE, context=_CONTEXT)
        _decrypt_key(stub, _ARN)
        assert active_only.decrypt(new_ciphertext, context=_CONTEXT) == _VALUE
        stub.assert_no_pending_responses()


def test_rejects_aliases_before_initializing_a_provider() -> None:
    with pytest.raises(ValueError, match="full KMS key ARNs"):
        AwsKmsBox("alias/application")
