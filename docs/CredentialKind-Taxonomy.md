# CredentialKind taxonomy

This is the canonical type vocabulary for issuance/evidence records. It has
exactly two top-level `CredentialKind` values. Do not add a third kind for a
pure proof or a reference.

| `CredentialKind` | Meaning | Further classification |
| --- | --- | --- |
| `Anchor` | A chain-owner anchor fact/record (for example an `EmailBinding` or `IssuedVc` anchor). An anchor is not a Verifiable Credential. | — |
| `Vc` | A credential. | `VcKind::W3cVc` — a W3C Verifiable Credential JSON document; `VcKind::NativeVc` — a non-W3C/native credential shape. |

Types live in `chain_owner_sdk::credential_kind::{CredentialKind, VcKind}` and
re-export at `chain_owner_sdk::{CredentialKind, VcKind}`.

The serialized values are `"anchor"`/`"vc"` for `CredentialKind` and
`"w3c_vc"`/`"native_vc"` for `VcKind`.

## Proofs and references are not a Credential kind

`AnchorProof`, `HostExecutionProof`, an anchor id, a VC hash, a receipt, or an
evidence reference is attached **to** an Anchor or Vc. It is never a
`CredentialKind::Proof`, `CredentialKind::Reference`, or any other third
variant. If a protocol needs to name a proof/reference, use its own dedicated
type (for example `AnchorProof`, `AttestationProof`, `String` reference id).

Examples:

- EmailBinding anchor → `CredentialKind::Anchor`.
- EmailBindingVC / PersonIdentityCredential / PersonServiceRelationshipVC →
  `CredentialKind::Vc` + `VcKind::W3cVc`.
- A non-W3C/native application credential → `CredentialKind::Vc` +
  `VcKind::NativeVc`.
- Host execution proof / AnchorProof v1 / a VC hash / receipt → evidence, not a
  `CredentialKind`.
