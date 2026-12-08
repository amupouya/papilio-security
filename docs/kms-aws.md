# AWS KMS envelope encryption

Use the optional AWS adapter when your AWS KMS key must remain in AWS. The
AWS Encryption SDK obtains a fresh data key from KMS, encrypts the data
locally, and embeds the encrypted data key in its native message format.
KMS calls do not include the application plaintext.

Install the extra from the development checkout.

```bash
python -m pip install '.[kms-aws]'
```

Save this as `example.py`. Configure AWS credentials with access to
`kms:GenerateDataKey` and `kms:Decrypt` for a symmetric encryption key, and
set `PAPILIO_KMS_ARN` to that key's full ARN. Run `python example.py`. It
prints `True` on a successful round trip.

```python
from os import environ

from papilio_security.crypto.kms import AwsKmsBox

box = AwsKmsBox(environ["PAPILIO_KMS_ARN"])
context = {"purpose": "invoice"}
ciphertext = box.encrypt(b"invoice", context=context)
print(box.decrypt(ciphertext, context=context) == b"invoice")
```

## Configure a box at startup

- Use full key ARNs, not aliases. New data uses only the active ARN. When
  replacing a key, pass its ARN in `previous_key_arns=(old_arn,)` to read
  existing messages. Remove it only when you no longer need to decrypt data
  wrapped by that key. The reader accepts one encrypted data key per message.
- By default the AWS SDK uses its normal credential and region settings.
  Supply a configured `botocore.session.Session` as `session` if you manage
  credentials, regional endpoints, or AWS retry settings yourself. Reuse
  the box. Encryption and decryption are synchronous, call AWS, and process
  the complete payload in memory.
- Pass the trusted, expected context fields on reads. The comparison happens
  after native authentication, before plaintext is returned. A mismatch
  raises `InvalidContext`. The AWS SDK can include additional fields of its
  own. Context is not secret and can appear in the message header and AWS
  audit logs.
- Store the returned bytes unchanged. This is the AWS Encryption SDK
  message format, not compact JWE or a raw KMS ciphertext blob. Native
  SDK errors propagate. `AwsEncryptionError` exposes the AWS Encryption
  SDK's base error type.

[AWS Encryption SDK concepts](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/concepts.html)
· [AWS strict key configuration](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/configure.html)
