# Opaque token lifecycles

Why a token was issued determines what can happen after it matches. Use
different codec instances for invitations, email verification, and
session refresh. The codec does not own persistence, delivery, or
authorization.

## Invitations and email verification

Create a separate `Tokens(purpose="invitation")` or
`Tokens(purpose="email-verification")` at startup. Issue the token, store
its public ID and verifier, and send the raw token only after the record
commits. Attach trusted facts to that record.

| Purpose | Persist with the token | Consume in one transaction |
| --- | --- | --- |
| Invitation | Invited address or user, organization, granted role, expiration | Claim the unused invite and grant membership to the intended identity. |
| Email verification | Account, exact pending address, expiration | Claim the unused token and mark that address as verified only if it is still pending. |

Load the record by the parsed ID, verify the token, and recheck all
preconditions in the same transaction that applies the outcome. Do not
accept an account, role, or email address from the request in place of
the stored facts. A different codec can use [keyed verifiers](tokens.md#keep-the-verifier-key-separate)
without changing the transaction boundary.

## Refresh rotation and replay

Install the base package with `python -m pip install papilio-security`. Run
`python docs/refresh.py`. The [SQLite example](refresh.py) prints three
`True` values: the first refresh rotates, a repeat of the old token is
rejected, and a replay revokes the family so the replacement is also
rejected.

Keep the consumed verifier with its session family so a genuine replay
can be distinguished from an invalid token with a copied lookup ID.
Compare the verifier before reacting to replay. The successful consume
and replacement must share a transaction. The replay check and family
revocation must also share a transaction. Keep token state scoped to
the application, with the original session expiration. This demo does
not implement OAuth client binding, access-token issuance, or logout.

[OAuth security guidance on refresh rotation](https://www.rfc-editor.org/rfc/rfc9700.html#section-4.14.2)
