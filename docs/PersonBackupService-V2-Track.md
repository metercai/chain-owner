# Person Backup Service — Track A backup v2 API

Status: Track A implementation note (backup collection/catalog/object service).
This is not the overall trust-model rewrite. It uses did-sdk backup_v2 at
`26983fc` (commit `26983fc29184b206112c9ee6faf10bfb578678be`). New flows use
this v2 collection API; v1 single-envelope routes and tables remain legacy
and are never read by v2. There is no v1 read/conversion compatibility.

## Request authentication

All v2 endpoints use the existing P3 signed-request model unchanged:

```
aimail.person-backup.request/v1
<METHOD>
<exact path?query request target>
<signer did:key>
<unix timestamp>
<nonce: 32 lowercase hex>
<sha256 lowercase hex of raw body>
```

Headers are `x-person-backup-signer`, `x-person-backup-timestamp`,
`x-person-backup-nonce`, `x-person-backup-signature`. Nonces are persisted per
signer; no anonymous read or write is allowed (401).

Signer roles are collection-wide:
- **read** (GET catalog/objects): pinned owner, pinned recovery, or pinned
  passphrase-derived `backup_access_authority`;
- **write** (PUT catalog/objects): pinned owner or pinned recovery only.
  `backup_access_authority` is read-only and receives 403 for writes;
- the first catalog must be created by the catalog's `owner_authority` and
  carry an owner signature (recovery alone is not accepted for creation).

Credentials are pinned from the first catalog: `owner_authority`,
`recovery_authority`, `backup_access_authority`, `person_id`, `created_at`, and
collection `kdf`. Any later catalog changing one of these pins is rejected.

## Catalog endpoints

A catalog body is the raw did-sdk `did_sdk::backup_v2::BackupCatalog` JSON object
(profile `did-ddk.person-backup-catalog/v2`), including its lowercase-hex
`owner_signature`. The service calls `BackupCatalog::open(body)` (structure,
canonical object/reference rules, owner/recovery signature and catalog digest)
before accepting it. Catalog metadata is not encrypted (per did-sdk v2).

| route | meaning |
| --- | --- |
| `PUT /person-backups/{backup_set_id}/catalog` | publish; revision is in the catalog body |
| `PUT /person-backups/{backup_set_id}/catalog/{catalog_revision}` | publish; path revision must equal body `catalog_revision` |
| `POST /person-backups/{backup_set_id}/catalog/publish` | publish; revision is in the catalog body |
| `GET /person-backups/{backup_set_id}/catalog` | latest catalog; optional `?revision=latest|N` |
| `GET /person-backups/{backup_set_id}/catalog/{catalog_revision}` | specific catalog |

PUT returns 201 for a newly accepted revision (200 for an identical same-revision
retry) and a small summary:
`backup_set_id`, `catalog_revision`, `catalog_digest`, owner/recovery/access
authority, `identity_count`, `private_block_count`. GET returns the raw catalog
JSON.

Catalog semantics:
- revision 1 must be empty (`identity=[]`, `private_blocks=[]`) and have no
  `previous_catalog_digest`; it establishes the collection and authority pins;
- a later catalog must have `catalog_revision = latest_revision + 1` and
  `previous_catalog_digest = latest catalog digest`;
- the complete old `identity` and `private_blocks` arrays must be an exact
  prefix of the new arrays (no replacement/removal/reorder);
- exactly one object reference must be appended per catalog revision (one new
  identity snapshot OR one private block);
- the new reference must have `catalog_revision` equal to the new revision and
  must exactly match the already-uploaded immutable object
  (host/version/parent/date/sequence/timezone/created_at/digest/size/canonical
  object ref);
- lower revision → 409 `catalog_rollback`; same revision with a different
  digest → 409 `catalog_revision_conflict`; a gap → 409 `catalog_revision_gap`;
  previous-digest mismatch → 409 `catalog_previous_digest_mismatch`;
- no catalog object is decrypted.

## Identity snapshot endpoints

Bodies/responses are the raw did-sdk `IdentitySnapshot` JSON object
(profile `did-ddk.person-backup-object/v2`): `host_id`, `identity_version`,
`parent_version`, `catalog_revision`, `created_at`, digest, size, nonce,
ciphertext. The object has no per-object signature in the did-v2 core; the
service validates its structure through `IdentitySnapshot::validate_structure`
and enforces exact catalog-reference binding (digest/size/etc.) at catalog
publication. Object ciphertext is never decrypted.

| route | meaning |
| --- | --- |
| `PUT /person-backups/{backup_set_id}/identity/{host_id}/{identity_version}` | upload immutable snapshot |
| `GET /person-backups/{backup_set_id}/identity/{host_id}` | latest (`?version=latest|N`; default latest) |
| `GET /person-backups/{backup_set_id}/identity/{host_id}/{identity_version}` | specific snapshot |

PUT requirements: path equals object fields; `person_id` equals collection;
`catalog_revision` equals current latest + 1; first host version is 1 with
`parent_version=null`; later versions must be `latest+1` with parent set to the
previous latest. Identical retry returns 200; different content at the same path
returns 409 `object_conflict` (immutable). GET checks the current catalog's
`identity_ref` (history is retained in the catalog) before returning the object.

## Private block endpoints

Bodies/responses are the raw did-sdk `PrivateDataBlock` JSON object (same object
profile): `date`, `timezone`, `sequence`, `catalog_revision`, `created_at`,
digest, size, nonce, ciphertext.

| route | meaning |
| --- | --- |
| `PUT /person-backups/{backup_set_id}/private/{date}/{sequence}` | upload immutable block |
| `GET /person-backups/{backup_set_id}/private/{date}` | latest for date (`?sequence=latest|N`; default latest) |
| `GET /person-backups/{backup_set_id}/private/{date}/{sequence}` | specific block |

PUT requires path date/sequence = object fields, `person_id`/`backup_set_id`
match the collection, `catalog_revision = latest + 1`, and sequence strictly
greater than the prior maximum for that date; one timezone per date. Identical
retry returns 200; different content at the same path is 409 `object_conflict`.

## Publication flow

1. owner builds `BackupCatalog::build(...)`, signs rev 1, and PUTs it;
2. owner seals the next object (using current catalog, so its `catalog_revision`
   is current+1) and PUTs the object at its path;
3. owner/recovery signs the catalog returned by did-sdk
   `append_identity_snapshot`/`append_private_block` and PUTs that catalog;
4. authenticated clients (owner, recovery, or access authority) GET the catalog,
   then independently GET any referenced identity snapshot or private block.

A pending object (uploaded before its catalog revision) is stored but is not
addressable through GET until a matching catalog references it. Missing objects
at catalog publication are rejected. v2 adds its own tables
`backup_v2_collections`, `backup_v2_catalogs`,
`backup_v2_identity_snapshots`, `backup_v2_private_blocks`; it never reads or
writes v1 tables. Catalog history is stored in full, but only object bytes for
the listed paths are served.

## Errors

Error JSON remains `{"error":"<code>","message":"..."}`. Principal v2 errors:

- 400: malformed query revision/version/sequence, invalid JSON;
- 401: missing/invalid request signature, request expiry, invalid catalog
  signature;
- 403: `not_authorized_for_backup_set` (including access-authority writes),
  authority/person/kdf/created-at pin mismatches;
- 404: `backup_set_not_found`, `catalog_revision_not_found`,
  `identity_snapshot_not_found`, `private_block_not_found`;
- 409: `catalog_rollback`, `catalog_revision_conflict`,
  `catalog_revision_gap`, `catalog_revision_mismatch`,
  `catalog_previous_digest_mismatch`, `catalog_append_only_violation`,
  `catalog_append_object_count_invalid`, `catalog_object_missing`,
  `catalog_reference_mismatch`, `object_conflict`, `object_path_mismatch`,
  `object_catalog_revision_conflict`, `identity_version_conflict`,
  `identity_parent_mismatch`, `private_sequence_conflict`,
  `private_timezone_mismatch`;
- 422: `invalid_catalog`, `invalid_identity_snapshot`,
  `invalid_private_block`, invalid initial catalog.
- 413: configured HTTP body limit; the existing service `[limits]` still bounds
  raw request bodies (the larger of max_identity_bytes/max_full_bytes).

Legacy v1 single-envelope routes continue to exist from the previous delivery
but v2 flows do not depend on them.
