//! Bound-collection catalog, identity-snapshot and private-block routes.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{OriginalUri, Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post};
use did_sdk::backup_authorization::{
    BackupAuthorization, BackupCapability, BackupHttpMethod, BackupPayloadClass,
};
use did_sdk::backup_v2::{
    BackupCatalog, IdentitySnapshot, IdentitySnapshotRef, PrivateDataBlock, PrivateDataBlockRef,
    catalog_object_ref, identity_snapshot_ref, private_data_block_ref,
};
use did_sdk::host_lifecycle::HostCurrentnessBundle;
use rusqlite::{Transaction, params};
use serde_json::{Value, json};

use crate::authorization::{
    capability_signer, check_first_acceptance, parse_authorization_header, parse_strict_value,
    require_request, validate_authorization, verify_with_binding, verify_write,
};
use crate::currentness::{
    HeadGate, compare_binding, current_gate, enforce_fence, head_failure, head_gate, observe,
};
use crate::error::BackupError;
use crate::http::{
    json_response, no_query, object_headers, require_json_content_type, single_query,
};
use crate::legacy::reject_legacy_headers;
use crate::store::{
    Collection, advance_catalog, insert_write_authorization, legacy_collection_exists,
    load_catalog_json, load_collection, load_identity, load_nonce, load_private,
    load_write_authorization, mark_host_collections_historical, object_count, set_classification,
    stored_bytes, supersede_object_authorizations,
};
use crate::{BackupState, now_unix, request_target, validate_backup_id};

pub(crate) fn router() -> Router<Arc<BackupState>> {
    Router::new()
        .route(
            "/person-backups/{backup_set_id}/catalog",
            get(get_catalog_query).put(put_catalog_body),
        )
        .route(
            "/person-backups/{backup_set_id}/catalog/publish",
            post(publish_catalog),
        )
        .route(
            "/person-backups/{backup_set_id}/catalog/{catalog_revision}",
            get(get_catalog_path).put(put_catalog_path),
        )
        .route(
            "/person-backups/{backup_set_id}/identity/{host_id}",
            get(get_identity_query),
        )
        .route(
            "/person-backups/{backup_set_id}/identity/{host_id}/{identity_version}",
            get(get_identity_path).put(put_identity_snapshot),
        )
        .route(
            "/person-backups/{backup_set_id}/private/{date}",
            get(get_private_query),
        )
        .route(
            "/person-backups/{backup_set_id}/private/{date}/{sequence}",
            get(get_private_path).put(put_private_block),
        )
        .route(
            "/person-backups/{backup_set_id}/authorization/{authorization_digest_hex}",
            get(get_authorization),
        )
}

fn v2_error(status: StatusCode, code: &'static str, message: impl Into<String>) -> BackupError {
    BackupError::new(status, code, message)
}

fn conflict(code: &'static str, message: impl Into<String>) -> BackupError {
    v2_error(StatusCode::CONFLICT, code, message)
}

fn invalid_catalog_message() -> BackupError {
    v2_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_catalog",
        "catalog structure is invalid",
    )
}

fn catalog_error(error: did_sdk::backup_v2::BackupV2Error) -> BackupError {
    match error {
        did_sdk::backup_v2::BackupV2Error::CatalogSignature(_) => v2_error(
            StatusCode::UNAUTHORIZED,
            "catalog_signature_invalid",
            "catalog owner signature is invalid",
        ),
        _ => invalid_catalog_message(),
    }
}

fn invalid_identity(message: impl Into<String>) -> BackupError {
    v2_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_identity_snapshot",
        message,
    )
}

fn invalid_private(message: impl Into<String>) -> BackupError {
    v2_error(
        StatusCode::UNPROCESSABLE_ENTITY,
        "invalid_private_block",
        message,
    )
}

fn now_i64() -> Result<i64, BackupError> {
    i64::try_from(now_unix()).map_err(|_| BackupError::internal("time is outside storage range"))
}

fn load_collection_for_request(
    state: &Arc<BackupState>,
    backup_set_id: &str,
) -> Result<Collection, BackupError> {
    let conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    if let Some(collection) = load_collection(&conn, backup_set_id)? {
        return Ok(collection);
    }
    if legacy_collection_exists(&conn, backup_set_id)? {
        return Err(BackupError::new(
            StatusCode::GONE,
            "legacy_collection_retired",
            "legacy unbound collection is not accepted",
        ));
    }
    Err(BackupError::new(
        StatusCode::NOT_FOUND,
        "collection_binding_not_found",
        "no binding exists for this collection",
    ))
}

fn persist_historical(
    state: &Arc<BackupState>,
    host_id: &str,
    version: Option<u64>,
    audit: Option<u64>,
    reason: &str,
) -> Result<(), BackupError> {
    let conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    mark_host_collections_historical(&conn, host_id, version, audit, reason)?;
    Ok(())
}

async fn gate_existing(
    state: &Arc<BackupState>,
    collection: &Collection,
    _backup_set_id: &str,
) -> Result<HostCurrentnessBundle, BackupError> {
    let authorization = &collection.authorization;
    let observation = observe(
        state.chain.as_ref(),
        authorization
            .person_id
            .as_ref()
            .map(|id| id.as_str())
            .unwrap_or_default(),
        authorization.host_id.as_deref().unwrap_or_default(),
        authorization
            .host_key_binding_hash
            .as_deref()
            .unwrap_or_default(),
        authorization.hia_id.as_deref().unwrap_or_default(),
    )
    .await;
    let bundle = match current_gate(observation, true) {
        Ok(bundle) => bundle,
        Err(failure) => {
            if failure.terminal {
                persist_historical(
                    state,
                    authorization.host_id.as_deref().unwrap_or_default(),
                    failure.state_version,
                    failure.audit_id,
                    failure.reason,
                )?;
            }
            return Err(failure.error);
        }
    };
    enforce_fence(
        collection.last_verified_state_version,
        collection.last_verified_audit_id,
        bundle.state_version,
        bundle.audit_id,
    )?;
    if compare_binding(authorization, &bundle).is_err() {
        persist_historical(
            state,
            authorization.host_id.as_deref().unwrap_or_default(),
            Some(bundle.state_version),
            Some(bundle.audit_id),
            "binding_generation_mismatch",
        )?;
        return Err(BackupError::new(
            StatusCode::GONE,
            "collection_archived",
            "collection authority generation is historical",
        ));
    }
    Ok(bundle)
}

fn check_head_and_persist(
    state: &Arc<BackupState>,
    collection: &Collection,
    bundle: &HostCurrentnessBundle,
) -> Result<HeadGate, BackupError> {
    let gate = head_gate(
        bundle,
        &collection.authorization.backup_set_id,
        collection.latest_revision,
        collection.latest_digest.as_deref(),
    );
    if let Some((error, classification)) = head_failure(gate) {
        let persisted_state = if collection.latest_revision == 0 && gate == HeadGate::NotCurrent {
            "provisional"
        } else {
            classification
        };
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        set_classification(
            &conn,
            &collection.authorization.backup_set_id,
            persisted_state,
            Some(bundle.state_version),
            Some(bundle.audit_id),
            None,
        )?;
        return Err(error);
    }
    Ok(gate)
}

fn auth_digest(authorization: &BackupAuthorization) -> Result<String, BackupError> {
    authorization.authorization_digest().map_err(|_| {
        BackupError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "cannot compute authorization digest",
        )
    })
}

fn parse_identity_bytes(body: &[u8]) -> Result<IdentitySnapshot, BackupError> {
    let value = parse_strict_value(body)?;
    let snapshot: IdentitySnapshot = serde_json::from_value(value).map_err(|_| {
        BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            "identity snapshot JSON is invalid",
        )
    })?;
    snapshot
        .validate_structure()
        .map_err(|_| invalid_identity("identity snapshot structural validation failed"))?;
    Ok(snapshot)
}

fn parse_private_bytes(body: &[u8]) -> Result<PrivateDataBlock, BackupError> {
    let value = parse_strict_value(body)?;
    let block: PrivateDataBlock = serde_json::from_value(value).map_err(|_| {
        BackupError::new(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            "private block JSON is invalid",
        )
    })?;
    block
        .validate_structure()
        .map_err(|_| invalid_private("private block structural validation failed"))?;
    Ok(block)
}

fn identity_summary(snapshot: &IdentitySnapshot) -> Value {
    json!({
        "backup_set_id": snapshot.backup_set_id,
        "object_type": "identity_snapshot",
        "object_ref": snapshot.object_ref(),
        "host_id": snapshot.host_id,
        "identity_version": snapshot.identity_version,
        "parent_version": snapshot.parent_version,
        "catalog_revision": snapshot.catalog_revision,
        "created_at": snapshot.created_at,
        "digest": snapshot.digest,
        "size": snapshot.size,
    })
}

fn private_summary(block: &PrivateDataBlock) -> Value {
    json!({
        "backup_set_id": block.backup_set_id,
        "object_type": "private_data_block",
        "object_ref": block.object_ref(),
        "block_id": block.block_id(),
        "date": block.date,
        "timezone": block.timezone,
        "sequence": block.sequence,
        "catalog_revision": block.catalog_revision,
        "created_at": block.created_at,
        "digest": block.digest,
        "size": block.size,
    })
}

fn catalog_summary(catalog: &BackupCatalog, digest: &str) -> Value {
    json!({
        "backup_set_id": catalog.backup_set_id,
        "catalog_revision": catalog.catalog_revision,
        "catalog_digest": digest,
        "owner_authority": catalog.owner_authority,
        "recovery_authority": catalog.recovery_authority,
        "backup_access_authority": catalog.backup_access_authority,
        "identity_count": catalog.identity.len(),
        "private_block_count": catalog.private_blocks.len(),
    })
}

fn latest_catalog(
    conn: &rusqlite::Connection,
    collection: &Collection,
) -> Result<Option<BackupCatalog>, BackupError> {
    if collection.latest_revision == 0 {
        return Ok(None);
    }
    let Some((json, _)) = load_catalog_json(
        conn,
        &collection.authorization.backup_set_id,
        collection.latest_revision,
    )?
    else {
        return Err(BackupError::internal("latest catalog row is missing"));
    };
    serde_json::from_str::<BackupCatalog>(&json)
        .map(Some)
        .map_err(|_| BackupError::internal("stored catalog JSON cannot be decoded"))
}

fn verify_identity_ref(
    tx: &Transaction<'_>,
    catalog: &BackupCatalog,
    entry: &IdentitySnapshotRef,
) -> Result<(), BackupError> {
    if entry.catalog_revision != catalog.catalog_revision {
        return Err(conflict(
            "catalog_reference_mismatch",
            "new identity reference must have the new catalog_revision",
        ));
    }
    let Some((json, _)) = load_identity(
        tx,
        &catalog.backup_set_id,
        &entry.host_id,
        entry.identity_version,
    )?
    else {
        return Err(conflict(
            "catalog_object_missing",
            "catalog references an identity snapshot that has not been uploaded",
        ));
    };
    let snapshot: IdentitySnapshot = serde_json::from_str(&json)
        .map_err(|_| BackupError::internal("stored identity snapshot cannot be decoded"))?;
    if snapshot.backup_set_id != catalog.backup_set_id
        || snapshot.person_id != catalog.person_id
        || snapshot.host_id != entry.host_id
        || snapshot.identity_version != entry.identity_version
        || snapshot.parent_version != entry.parent_version
        || snapshot.created_at != entry.created_at
        || snapshot.digest != entry.digest
        || snapshot.size != entry.size
        || snapshot.catalog_revision != entry.catalog_revision
        || snapshot.object_ref() != entry.snapshot_ref
    {
        return Err(conflict(
            "catalog_reference_mismatch",
            "catalog identity reference does not match the stored snapshot",
        ));
    }
    Ok(())
}

fn verify_private_ref(
    tx: &Transaction<'_>,
    catalog: &BackupCatalog,
    previous: &BackupCatalog,
    entry: &PrivateDataBlockRef,
) -> Result<(), BackupError> {
    if entry.catalog_revision != catalog.catalog_revision {
        return Err(conflict(
            "catalog_reference_mismatch",
            "new private reference must have the new catalog_revision",
        ));
    }
    let max_previous_sequence = previous
        .private_blocks
        .iter()
        .filter(|old| old.date == entry.date)
        .map(|old| old.sequence)
        .max()
        .unwrap_or(0);
    if entry.sequence <= max_previous_sequence {
        return Err(conflict(
            "private_sequence_conflict",
            "private sequence must increase monotonically for its date",
        ));
    }
    if previous
        .private_blocks
        .iter()
        .any(|old| old.date == entry.date && old.timezone != entry.timezone)
    {
        return Err(conflict(
            "private_timezone_mismatch",
            "private block timezone does not match the date's existing timezone",
        ));
    }
    let Some((json, _)) = load_private(tx, &catalog.backup_set_id, &entry.date, entry.sequence)?
    else {
        return Err(conflict(
            "catalog_object_missing",
            "catalog references a private block that has not been uploaded",
        ));
    };
    let block: PrivateDataBlock = serde_json::from_str(&json)
        .map_err(|_| BackupError::internal("stored private block cannot be decoded"))?;
    if block.backup_set_id != catalog.backup_set_id
        || block.person_id != catalog.person_id
        || block.date != entry.date
        || block.timezone != entry.timezone
        || block.sequence != entry.sequence
        || block.created_at != entry.created_at
        || block.digest != entry.digest
        || block.size != entry.size
        || block.catalog_revision != entry.catalog_revision
        || block.block_id() != entry.block_id
        || block.object_ref() != entry.block_ref
    {
        return Err(conflict(
            "catalog_reference_mismatch",
            "catalog private reference does not match the stored block",
        ));
    }
    Ok(())
}

fn verify_catalog_append(
    tx: &Transaction<'_>,
    previous: &BackupCatalog,
    catalog: &BackupCatalog,
) -> Result<(), BackupError> {
    if catalog.identity.len() < previous.identity.len()
        || catalog.identity[..previous.identity.len()] != previous.identity[..]
        || catalog.private_blocks.len() < previous.private_blocks.len()
        || catalog.private_blocks[..previous.private_blocks.len()] != previous.private_blocks[..]
    {
        return Err(conflict(
            "catalog_append_only_violation",
            "catalog references must retain the complete previous lists",
        ));
    }
    let added_identity = &catalog.identity[previous.identity.len()..];
    let added_private = &catalog.private_blocks[previous.private_blocks.len()..];
    if added_identity.len() + added_private.len() != 1 {
        return Err(conflict(
            "catalog_append_object_count_invalid",
            "one catalog revision must append exactly one object",
        ));
    }
    if let Some(entry) = added_identity.first() {
        verify_identity_ref(tx, catalog, entry)?;
    }
    if let Some(entry) = added_private.first() {
        verify_private_ref(tx, catalog, previous, entry)?;
    }
    Ok(())
}

fn verify_catalog_pins(
    catalog: &BackupCatalog,
    collection: &Collection,
) -> Result<(), BackupError> {
    let binding = &collection.authorization;
    let owner = binding.owner_authority.as_deref();
    let recovery = binding.recovery_authority.as_deref();
    let access = binding.backup_access_authority.as_deref();
    if catalog.profile != did_sdk::backup_v2::PERSON_BACKUP_CATALOG_PROFILE
        || catalog.backup_set_id != binding.backup_set_id
        || binding
            .person_id
            .as_ref()
            .is_none_or(|id| catalog.person_id != *id)
        || Some(catalog.owner_authority.as_str()) != owner
        || Some(catalog.recovery_authority.as_str()) != recovery
        || Some(catalog.backup_access_authority.as_str()) != access
        || binding.catalog_salt.as_deref() != Some(catalog.catalog_salt.as_str())
        || binding.catalog_created_at.as_deref() != Some(catalog.created_at.as_str())
    {
        return Err(conflict(
            "collection_binding_mismatch",
            "catalog fields do not match the immutable collection binding",
        ));
    }
    if catalog
        .identity
        .iter()
        .any(|entry| Some(entry.host_id.as_str()) != binding.host_id.as_deref())
        || catalog
            .identity_latest
            .keys()
            .any(|host| Some(host.as_str()) != binding.host_id.as_deref())
    {
        return Err(conflict(
            "catalog_identity_host_mismatch",
            "bound collection catalog may reference only the bound HostID",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn put_catalog_inner(
    state: &Arc<BackupState>,
    backup_set_id: String,
    expected_revision: Option<u64>,
    method: BackupHttpMethod,
    target: String,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, BackupError> {
    reject_legacy_headers(&headers)?;
    validate_backup_id(&backup_set_id)?;
    let authorization = parse_authorization_header(&headers)?;
    validate_authorization(&authorization, false)?;
    if authorization.backup_set_id != backup_set_id {
        return Err(v2_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_authorization",
            "authorization backup_set_id does not equal the path",
        ));
    }
    let now = now_unix();
    let class = BackupPayloadClass::Catalog;
    require_request(&authorization, method, &target)?;
    require_json_content_type(&headers)?;
    if body.len() as u64 > state.config.body_limit() {
        return Err(v2_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "payload_too_large",
            "catalog body exceeds the service body limit",
        ));
    }
    let raw_value = parse_strict_value(&body)?;
    let catalog: BackupCatalog =
        serde_json::from_value(raw_value.clone()).map_err(|_| invalid_catalog_message())?;
    catalog.validate_structure().map_err(catalog_error)?;
    if catalog.backup_set_id != backup_set_id {
        return Err(conflict(
            "catalog_backup_set_mismatch",
            "catalog.backup_set_id must equal the path",
        ));
    }
    if let Some(expected) = expected_revision
        && catalog.catalog_revision != expected
    {
        return Err(conflict(
            "catalog_revision_mismatch",
            "path catalog_revision must equal catalog.catalog_revision",
        ));
    }
    if catalog.catalog_revision == 0
        || catalog.catalog_revision > state.config.limits.max_v2_catalog_revisions
    {
        return Err(conflict(
            "catalog_revision_quota_exceeded",
            "catalog revision exceeds max_v2_catalog_revisions",
        ));
    }
    let digest = catalog
        .catalog_digest()
        .map_err(|_| BackupError::internal("catalog digest computation failed"))?;
    let object_ref = catalog_object_ref(&backup_set_id, catalog.catalog_revision);
    verify_write(
        &authorization,
        method,
        &target,
        class,
        &object_ref,
        &raw_value,
    )?;
    let auth_digest = auth_digest(&authorization)?;

    let lock = state.collection_lock(&backup_set_id).await;
    let _guard = lock.lock().await;
    let collection = load_collection_for_request(state, &backup_set_id)?;
    verify_with_binding(&authorization, &collection.authorization)?;
    let capability = authorization.capability.ok_or_else(|| {
        v2_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_authorization",
            "capability is required",
        )
    })?;
    let signer = capability_signer(&collection.authorization, capability)?.to_string();
    state.rate_limit(&signer, now)?;
    if collection.state == "historical" {
        return Err(v2_error(
            StatusCode::GONE,
            "collection_archived",
            "collection is historical/archived for writes",
        ));
    }
    if catalog.owner_authority
        != collection
            .authorization
            .owner_authority
            .clone()
            .unwrap_or_default()
        || catalog.recovery_authority
            != collection
                .authorization
                .recovery_authority
                .clone()
                .unwrap_or_default()
        || catalog.backup_access_authority
            != collection
                .authorization
                .backup_access_authority
                .clone()
                .unwrap_or_default()
    {
        return Err(conflict(
            "collection_binding_mismatch",
            "catalog authorities do not match the immutable binding",
        ));
    }
    catalog
        .verify_owner_signature_with(
            collection
                .authorization
                .owner_authority
                .as_deref()
                .unwrap_or_default(),
        )
        .map_err(catalog_error)?;
    verify_catalog_pins(&catalog, &collection)?;
    let nonce_record = {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        load_nonce(&conn, &backup_set_id, &authorization.nonce)?
    };
    if let Some(record) = nonce_record {
        if record.authorization_digest != auth_digest {
            return Err(conflict(
                "authorization_nonce_reused",
                "authorization nonce was accepted for a different authorization",
            ));
        }
        let stored = {
            let conn = state
                .db
                .lock()
                .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
            load_write_authorization(&conn, &backup_set_id, &auth_digest)?
        }
        .ok_or_else(|| {
            conflict(
                "authorization_conflict",
                "nonce ledger entry has no matching committed write authorization",
            )
        })?;
        if !stored.active {
            return Err(conflict(
                "object_conflict",
                "superseded orphan authorization can no longer replay success",
            ));
        }
        let pre = gate_existing(state, &collection, &backup_set_id).await?;
        let _ = check_head_and_persist(state, &collection, &pre)?;
        let final_bundle = gate_existing(state, &collection, &backup_set_id).await?;
        enforce_fence(
            pre.state_version,
            pre.audit_id,
            final_bundle.state_version,
            final_bundle.audit_id,
        )?;
        let _ = check_head_and_persist(state, &collection, &final_bundle)?;
        {
            let conn = state
                .db
                .lock()
                .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
            set_classification(
                &conn,
                &backup_set_id,
                "current",
                Some(final_bundle.state_version),
                Some(final_bundle.audit_id),
                None,
            )?;
        }
        let body: Value = serde_json::from_str(&stored.result_body_json)
            .map_err(|_| BackupError::internal("stored result JSON cannot be decoded"))?;
        let headers = object_headers(
            "current",
            Some(&auth_digest),
            Some(BackupPayloadClass::Catalog.as_str()),
            true,
        );
        return Ok(json_response(StatusCode::OK, body, &headers));
    }
    check_first_acceptance(&authorization, now)?;

    let pre = gate_existing(state, &collection, &backup_set_id).await?;
    let _ = check_head_and_persist(state, &collection, &pre)?;

    let mut idempotent = false;
    let mut new_revision = false;
    let mut post_state = "current";
    let final_status;
    let catalog_json;
    {
        let mut conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        let latest = latest_catalog(&conn, &collection)?;
        if catalog.catalog_revision < collection.latest_revision {
            return Err(conflict(
                "catalog_rollback",
                "catalog revision is older than the latest accepted revision",
            ));
        }
        if catalog.catalog_revision == collection.latest_revision {
            if collection.latest_digest.as_deref() != Some(digest.as_str()) {
                return Err(conflict(
                    "catalog_revision_conflict",
                    "same catalog revision has a different digest",
                ));
            }
            // A fresh authorization may confirm an exact existing revision. It mutates only
            // protocol metadata, but quota is still checked against the durable catalog/object
            // bytes before that mutation (never double-counting the unchanged catalog).
            if stored_bytes_in_conn(&conn, &backup_set_id)?
                > state.config.limits.max_v2_collection_total_bytes
            {
                return Err(conflict(
                    "collection_storage_quota_exceeded",
                    "stored bytes exceed the per-collection quota",
                ));
            }
            idempotent = true;
            final_status = StatusCode::OK;
        } else if collection.latest_revision == 0 {
            if catalog.catalog_revision != 1 {
                return Err(conflict(
                    "catalog_revision_gap",
                    "first catalog revision must be 1",
                ));
            }
            if !catalog.identity.is_empty() || !catalog.private_blocks.is_empty() {
                return Err(v2_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_initial_catalog",
                    "initial catalog must be empty",
                ));
            }
            if collection.authorization.initial_catalog_digest.as_deref() != Some(digest.as_str()) {
                return Err(v2_error(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid_initial_catalog",
                    "initial catalog digest does not equal the binding initial_catalog_digest",
                ));
            }
            new_revision = true;
            post_state = "provisional";
            final_status = StatusCode::CREATED;
        } else {
            if catalog.catalog_revision != collection.latest_revision + 1 {
                return Err(conflict(
                    "catalog_revision_gap",
                    "catalog revision must equal latest_revision + 1",
                ));
            }
            if catalog.previous_catalog_digest != collection.latest_digest {
                return Err(conflict(
                    "catalog_previous_digest_mismatch",
                    "previous_catalog_digest must equal the latest accepted digest",
                ));
            }
            let Some(previous) = latest.as_ref() else {
                return Err(BackupError::internal("latest catalog is missing"));
            };
            let tx = conn
                .transaction()
                .map_err(|_| BackupError::internal("transaction failed"))?;
            verify_catalog_append(&tx, previous, &catalog)?;
            drop(tx);
            new_revision = true;
            post_state = "inactive";
            final_status = StatusCode::CREATED;
        }
        catalog_json = serde_json::to_string(&catalog)
            .map_err(|_| BackupError::internal("catalog serialization failed"))?;
        if new_revision {
            let projected =
                stored_bytes_tx(&conn, &backup_set_id)?.saturating_add(catalog_json.len() as u64);
            if projected > state.config.limits.max_v2_collection_total_bytes {
                return Err(conflict(
                    "collection_storage_quota_exceeded",
                    "stored bytes would exceed the per-collection quota",
                ));
            }
        }
    }

    let final_bundle = gate_existing(state, &collection, &backup_set_id).await?;
    enforce_fence(
        pre.state_version,
        pre.audit_id,
        final_bundle.state_version,
        final_bundle.audit_id,
    )?;
    let final_gate = check_head_and_persist(state, &collection, &final_bundle)?;
    if final_gate == HeadGate::FirstAllowed && !new_revision {
        return Err(conflict(
            "collection_not_current",
            "collection is not current for this write",
        ));
    }
    let mut commit_conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    let tx = commit_conn
        .transaction()
        .map_err(|_| BackupError::internal("transaction failed"))?;
    let status_code = if new_revision {
        tx.execute(
            "INSERT INTO backup_catalogs \
             (backup_set_id, catalog_revision, catalog_digest, catalog_json, \
              primary_write_authorization_digest, received_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                &backup_set_id,
                i64::try_from(catalog.catalog_revision)
                    .map_err(|_| BackupError::internal("catalog revision range"))?,
                &digest,
                &catalog_json,
                &auth_digest,
                now_i64()?,
            ],
        )
        .map_err(|_| BackupError::internal("catalog insert failed"))?;
        advance_catalog(
            &tx,
            &backup_set_id,
            catalog.catalog_revision,
            &digest,
            post_state,
            final_bundle.state_version,
            final_bundle.audit_id,
        )?;
        StatusCode::CREATED
    } else {
        set_classification(
            &tx,
            &backup_set_id,
            "current",
            Some(final_bundle.state_version),
            Some(final_bundle.audit_id),
            None,
        )?;
        StatusCode::OK
    };
    let result = catalog_summary(&catalog, &digest);
    let result_json = serde_json::to_string(&result)
        .map_err(|_| BackupError::internal("result serialization failed"))?;
    insert_write_authorization(
        &tx,
        &backup_set_id,
        &auth_digest,
        &authorization.nonce,
        BackupCapability::Writer.as_str(),
        method.as_str(),
        &target,
        class.as_str(),
        &object_ref,
        authorization.body_digest.as_deref().unwrap_or_default(),
        &serde_json::to_string(&authorization)
            .map_err(|_| BackupError::internal("authorization serialization failed"))?,
        status_code.as_u16(),
        &result_json,
        if idempotent {
            "accepted_idempotent"
        } else {
            "accepted_write"
        },
        true,
    )?;
    tx.commit()
        .map_err(|_| BackupError::internal("transaction commit failed"))?;
    let headers = object_headers(post_state, Some(&auth_digest), Some(class.as_str()), false);
    Ok(json_response(final_status, result, &headers))
}

fn stored_bytes_tx(conn: &rusqlite::Connection, backup_set_id: &str) -> Result<u64, BackupError> {
    // Use the same calculation inside a short savepoint-free read transaction.
    let tx = conn
        .unchecked_transaction()
        .map_err(|_| BackupError::internal("transaction failed"))?;
    stored_bytes(&tx, backup_set_id)
}

async fn put_catalog_body(
    State(state): State<Arc<BackupState>>,
    Path(backup_set_id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Response, BackupError> {
    no_query(query.as_deref())?;
    let target = request_target(&uri);
    put_catalog_inner(
        &state,
        backup_set_id,
        None,
        BackupHttpMethod::Put,
        target,
        headers,
        body,
    )
    .await
}

async fn put_catalog_path(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, revision)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Response, BackupError> {
    no_query(query.as_deref())?;
    let revision = revision.parse::<u64>().map_err(|_| {
        v2_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "catalog_revision must be an integer",
        )
    })?;
    let target = request_target(&uri);
    put_catalog_inner(
        &state,
        backup_set_id,
        Some(revision),
        BackupHttpMethod::Put,
        target,
        headers,
        body,
    )
    .await
}

async fn publish_catalog(
    State(state): State<Arc<BackupState>>,
    Path(backup_set_id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Response, BackupError> {
    no_query(query.as_deref())?;
    let target = request_target(&uri);
    put_catalog_inner(
        &state,
        backup_set_id,
        None,
        BackupHttpMethod::Post,
        target,
        headers,
        body,
    )
    .await
}

fn read_nonce_and_authorize(
    state: &Arc<BackupState>,
    backup_set_id: &str,
    target: &str,
    method: BackupHttpMethod,
    headers: &HeaderMap,
    now: u64,
) -> Result<(BackupAuthorization, Collection, String), BackupError> {
    let authorization = parse_authorization_header(headers)?;
    validate_authorization(&authorization, false)?;
    if authorization.backup_set_id != backup_set_id {
        return Err(v2_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_authorization",
            "authorization backup_set_id does not equal the path",
        ));
    }
    require_request(&authorization, method, target)?;
    let collection = load_collection_for_request(state, backup_set_id)?;
    verify_with_binding(&authorization, &collection.authorization)?;
    let capability = authorization.capability.ok_or_else(|| {
        v2_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_authorization",
            "capability is required",
        )
    })?;
    let signer = capability_signer(&collection.authorization, capability)?.to_string();
    state.rate_limit(&signer, now)?;
    let digest = auth_digest(&authorization)?;
    {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        if load_nonce(&conn, backup_set_id, &authorization.nonce)?.is_some() {
            return Err(conflict(
                "authorization_nonce_reused",
                "read nonce was already accepted by this collection",
            ));
        }
        check_first_acceptance(&authorization, now)?;
    }
    Ok((authorization, collection, digest))
}

fn consume_read_nonce(
    state: &Arc<BackupState>,
    backup_set_id: &str,
    authorization: &BackupAuthorization,
    digest: &str,
    operation: &str,
    now: u64,
) -> Result<(), BackupError> {
    let mut conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    let tx = conn
        .transaction()
        .map_err(|_| BackupError::internal("transaction failed"))?;
    if load_nonce(&tx, backup_set_id, &authorization.nonce)?.is_some() {
        return Err(conflict(
            "authorization_nonce_reused",
            "read nonce was already accepted by this collection",
        ));
    }
    check_first_acceptance(authorization, now)?;
    crate::store::insert_nonce(
        &tx,
        backup_set_id,
        &authorization.nonce,
        digest,
        operation,
        "read_ok",
    )?;
    tx.commit()
        .map_err(|_| BackupError::internal("transaction commit failed"))
}

fn get_catalog_inner(
    state: &Arc<BackupState>,
    backup_set_id: String,
    revision: Option<&str>,
    target: String,
    headers: HeaderMap,
) -> Result<Response, BackupError> {
    reject_legacy_headers(&headers)?;
    validate_backup_id(&backup_set_id)?;
    let now = now_unix();
    let (authorization, collection, digest) = read_nonce_and_authorize(
        state,
        &backup_set_id,
        &target,
        BackupHttpMethod::Get,
        &headers,
        now,
    )?;
    let revision = match revision {
        None | Some("latest") => collection.latest_revision,
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| BackupError::invalid("revision must be an integer or latest"))?,
    };
    let (json, primary_auth) = {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        load_catalog_json(&conn, &backup_set_id, revision)?.ok_or_else(|| {
            v2_error(
                StatusCode::NOT_FOUND,
                "catalog_revision_not_found",
                "no catalog exists at this revision",
            )
        })?
    };
    consume_read_nonce(
        state,
        &backup_set_id,
        &authorization,
        &digest,
        "request_read",
        now,
    )?;
    let value: Value = serde_json::from_str(&json)
        .map_err(|_| BackupError::internal("stored catalog JSON cannot be decoded"))?;
    let headers = object_headers(
        &collection.state,
        Some(&primary_auth),
        Some(BackupPayloadClass::Catalog.as_str()),
        false,
    );
    Ok(json_response(StatusCode::OK, value, &headers))
}

async fn get_catalog_query(
    State(state): State<Arc<BackupState>>,
    Path(backup_set_id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<Response, BackupError> {
    let revision = single_query(query.as_deref(), "revision")?;
    let target = request_target(&uri);
    get_catalog_inner(&state, backup_set_id, revision.as_deref(), target, headers)
}

async fn get_catalog_path(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, catalog_revision)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<Response, BackupError> {
    no_query(query.as_deref())?;
    let target = request_target(&uri);
    get_catalog_inner(
        &state,
        backup_set_id,
        Some(&catalog_revision),
        target,
        headers,
    )
}

fn get_identity_inner(
    state: &Arc<BackupState>,
    backup_set_id: String,
    host_id: String,
    requested_version: Option<&str>,
    target: String,
    headers: HeaderMap,
) -> Result<Response, BackupError> {
    reject_legacy_headers(&headers)?;
    validate_backup_id(&backup_set_id)?;
    let now = now_unix();
    let (authorization, collection, digest) = read_nonce_and_authorize(
        state,
        &backup_set_id,
        &target,
        BackupHttpMethod::Get,
        &headers,
        now,
    )?;
    let latest = {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        latest_catalog(&conn, &collection)?
    }
    .ok_or_else(|| {
        v2_error(
            StatusCode::NOT_FOUND,
            "identity_snapshot_not_found",
            "no published catalog exists for this collection",
        )
    })?;
    let version = match requested_version {
        None | Some("latest") => {
            latest
                .identity_latest
                .get(&host_id)
                .copied()
                .ok_or_else(|| {
                    v2_error(
                        StatusCode::NOT_FOUND,
                        "identity_snapshot_not_found",
                        "no identity snapshot exists for this host",
                    )
                })?
        }
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| BackupError::invalid("identity version must be an integer or latest"))?,
    };
    if latest.identity_ref(&host_id, version).is_none() {
        return Err(v2_error(
            StatusCode::NOT_FOUND,
            "identity_snapshot_not_found",
            "no identity snapshot exists for this host/version",
        ));
    }
    let (json, primary_auth) = {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        load_identity(&conn, &backup_set_id, &host_id, version)?.ok_or_else(|| {
            v2_error(
                StatusCode::NOT_FOUND,
                "identity_snapshot_not_found",
                "catalog-referenced identity snapshot is missing",
            )
        })?
    };
    consume_read_nonce(
        state,
        &backup_set_id,
        &authorization,
        &digest,
        "request_read",
        now,
    )?;
    let value: Value = serde_json::from_str(&json)
        .map_err(|_| BackupError::internal("stored identity snapshot cannot be decoded"))?;
    let headers = object_headers(
        &collection.state,
        Some(&primary_auth),
        Some(BackupPayloadClass::IdentityPayloadV2.as_str()),
        false,
    );
    Ok(json_response(StatusCode::OK, value, &headers))
}

async fn get_identity_query(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, host_id)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<Response, BackupError> {
    let version = single_query(query.as_deref(), "version")?;
    let target = request_target(&uri);
    get_identity_inner(
        &state,
        backup_set_id,
        host_id,
        version.as_deref(),
        target,
        headers,
    )
}

async fn get_identity_path(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, host_id, identity_version)): Path<(String, String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<Response, BackupError> {
    no_query(query.as_deref())?;
    let target = request_target(&uri);
    get_identity_inner(
        &state,
        backup_set_id,
        host_id,
        Some(&identity_version),
        target,
        headers,
    )
}

fn get_private_inner(
    state: &Arc<BackupState>,
    backup_set_id: String,
    date: String,
    requested_sequence: Option<&str>,
    target: String,
    headers: HeaderMap,
) -> Result<Response, BackupError> {
    reject_legacy_headers(&headers)?;
    validate_backup_id(&backup_set_id)?;
    let now = now_unix();
    let (authorization, collection, digest) = read_nonce_and_authorize(
        state,
        &backup_set_id,
        &target,
        BackupHttpMethod::Get,
        &headers,
        now,
    )?;
    let latest = {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        latest_catalog(&conn, &collection)?
    }
    .ok_or_else(|| {
        v2_error(
            StatusCode::NOT_FOUND,
            "private_block_not_found",
            "no published catalog exists for this collection",
        )
    })?;
    let sequence = match requested_sequence {
        None | Some("latest") => latest
            .private_blocks
            .iter()
            .filter(|entry| entry.date == date)
            .map(|entry| entry.sequence)
            .max()
            .ok_or_else(|| {
                v2_error(
                    StatusCode::NOT_FOUND,
                    "private_block_not_found",
                    "no private block exists for this date",
                )
            })?,
        Some(value) => value
            .parse::<u64>()
            .map_err(|_| BackupError::invalid("sequence must be an integer or latest"))?,
    };
    if latest.private_block_ref(&date, sequence).is_none() {
        return Err(v2_error(
            StatusCode::NOT_FOUND,
            "private_block_not_found",
            "no private block exists for this date/sequence",
        ));
    }
    let (json, primary_auth) = {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        load_private(&conn, &backup_set_id, &date, sequence)?.ok_or_else(|| {
            v2_error(
                StatusCode::NOT_FOUND,
                "private_block_not_found",
                "catalog-referenced private block is missing",
            )
        })?
    };
    consume_read_nonce(
        state,
        &backup_set_id,
        &authorization,
        &digest,
        "request_read",
        now,
    )?;
    let value: Value = serde_json::from_str(&json)
        .map_err(|_| BackupError::internal("stored private block cannot be decoded"))?;
    let headers = object_headers(
        &collection.state,
        Some(&primary_auth),
        Some(BackupPayloadClass::PrivateBlock.as_str()),
        false,
    );
    Ok(json_response(StatusCode::OK, value, &headers))
}

async fn get_private_query(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, date)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<Response, BackupError> {
    let sequence = single_query(query.as_deref(), "sequence")?;
    let target = request_target(&uri);
    get_private_inner(
        &state,
        backup_set_id,
        date,
        sequence.as_deref(),
        target,
        headers,
    )
}

async fn get_private_path(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, date, sequence)): Path<(String, String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<Response, BackupError> {
    no_query(query.as_deref())?;
    let target = request_target(&uri);
    get_private_inner(
        &state,
        backup_set_id,
        date,
        Some(&sequence),
        target,
        headers,
    )
}

async fn get_authorization(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, authorization_digest_hex)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<Response, BackupError> {
    reject_legacy_headers(&headers)?;
    no_query(query.as_deref())?;
    validate_backup_id(&backup_set_id)?;
    if authorization_digest_hex.len() != 64
        || !authorization_digest_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(BackupError::invalid(
            "authorization digest path must be 64 lowercase hex characters",
        ));
    }
    let now = now_unix();
    let target = request_target(&uri);
    let (authorization, collection, digest) = read_nonce_and_authorize(
        &state,
        &backup_set_id,
        &target,
        BackupHttpMethod::Get,
        &headers,
        now,
    )?;
    let wanted = format!("blake2b:{authorization_digest_hex}");
    let manifest = {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        load_write_authorization(&conn, &backup_set_id, &wanted)?
    }
    .ok_or_else(|| {
        v2_error(
            StatusCode::NOT_FOUND,
            "authorization_not_found",
            "no write authorization manifest exists for this digest",
        )
    })?;
    consume_read_nonce(
        &state,
        &backup_set_id,
        &authorization,
        &digest,
        "request_read",
        now,
    )?;
    let value: Value = serde_json::from_str(&manifest.authorization_json)
        .map_err(|_| BackupError::internal("stored authorization JSON cannot be decoded"))?;
    let headers = object_headers(&collection.state, None, None, false);
    Ok(json_response(StatusCode::OK, value, &headers))
}

fn write_authorization_json(authorization: &BackupAuthorization) -> Result<String, BackupError> {
    serde_json::to_string(authorization)
        .map_err(|_| BackupError::internal("authorization serialization failed"))
}

#[allow(clippy::too_many_arguments)]
async fn put_identity_snapshot(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, host_id, identity_version)): Path<(String, String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Response, BackupError> {
    reject_legacy_headers(&headers)?;
    no_query(query.as_deref())?;
    validate_backup_id(&backup_set_id)?;
    let identity_version = identity_version
        .parse::<u64>()
        .map_err(|_| BackupError::invalid("identity_version must be an integer"))?;
    let target = request_target(&uri);
    let now = now_unix();
    let authorization = parse_authorization_header(&headers)?;
    validate_authorization(&authorization, false)?;
    if authorization.backup_set_id != backup_set_id {
        return Err(v2_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_authorization",
            "authorization backup_set_id does not equal the path",
        ));
    }
    require_request(&authorization, BackupHttpMethod::Put, &target)?;
    require_json_content_type(&headers)?;
    if body.len() as u64 > state.config.limits.max_v2_identity_object_bytes {
        return Err(v2_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "identity_snapshot_too_large",
            "identity snapshot body exceeds max_v2_identity_object_bytes",
        ));
    }
    let raw_value = parse_strict_value(&body)?;
    let snapshot = parse_identity_bytes(&body)?;
    if snapshot.host_id != host_id || snapshot.identity_version != identity_version {
        return Err(conflict(
            "object_path_mismatch",
            "identity snapshot host_id/identity_version must equal the path",
        ));
    }
    let object_ref = identity_snapshot_ref(&backup_set_id, &host_id, identity_version);
    verify_write(
        &authorization,
        BackupHttpMethod::Put,
        &target,
        BackupPayloadClass::IdentityPayloadV2,
        &object_ref,
        &raw_value,
    )?;
    let auth_digest = auth_digest(&authorization)?;
    let lock = state.collection_lock(&backup_set_id).await;
    let _guard = lock.lock().await;
    let collection = load_collection_for_request(&state, &backup_set_id)?;
    verify_with_binding(&authorization, &collection.authorization)?;
    let capability = authorization.capability.ok_or_else(|| {
        v2_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_authorization",
            "capability is required",
        )
    })?;
    let signer = capability_signer(&collection.authorization, capability)?.to_string();
    state.rate_limit(&signer, now)?;
    if collection.state == "historical" {
        return Err(v2_error(
            StatusCode::GONE,
            "collection_archived",
            "collection is historical/archived for writes",
        ));
    }
    if Some(host_id.as_str()) != collection.authorization.host_id.as_deref() {
        return Err(conflict(
            "catalog_identity_host_mismatch",
            "identity snapshot host_id is not the bound HostID",
        ));
    }
    if snapshot.backup_set_id != backup_set_id
        || collection
            .authorization
            .person_id
            .as_ref()
            .is_none_or(|person| snapshot.person_id != *person)
    {
        return Err(conflict(
            "collection_binding_mismatch",
            "identity snapshot backup_set_id/person_id does not match the binding",
        ));
    }
    if collection.latest_revision == 0 {
        return Err(conflict(
            "collection_not_current",
            "identity objects require a published first catalog and anchored head",
        ));
    }
    let nonce_record = {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        load_nonce(&conn, &backup_set_id, &authorization.nonce)?
    };
    if let Some(record) = nonce_record {
        if record.authorization_digest != auth_digest {
            return Err(conflict(
                "authorization_nonce_reused",
                "authorization nonce was accepted for a different authorization",
            ));
        }
        let stored = {
            let conn = state
                .db
                .lock()
                .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
            load_write_authorization(&conn, &backup_set_id, &auth_digest)?
        }
        .ok_or_else(|| {
            conflict(
                "authorization_conflict",
                "nonce ledger entry has no matching committed write authorization",
            )
        })?;
        if !stored.active {
            return Err(conflict(
                "object_conflict",
                "superseded orphan authorization can no longer replay success",
            ));
        }
        let pre = gate_existing(&state, &collection, &backup_set_id).await?;
        let _ = check_head_and_persist(&state, &collection, &pre)?;
        let final_bundle = gate_existing(&state, &collection, &backup_set_id).await?;
        enforce_fence(
            pre.state_version,
            pre.audit_id,
            final_bundle.state_version,
            final_bundle.audit_id,
        )?;
        let _ = check_head_and_persist(&state, &collection, &final_bundle)?;
        {
            let conn = state
                .db
                .lock()
                .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
            set_classification(
                &conn,
                &backup_set_id,
                "current",
                Some(final_bundle.state_version),
                Some(final_bundle.audit_id),
                None,
            )?;
        }
        let body: Value = serde_json::from_str(&stored.result_body_json)
            .map_err(|_| BackupError::internal("stored result JSON cannot be decoded"))?;
        let headers = object_headers(
            "current",
            Some(&auth_digest),
            Some(BackupPayloadClass::IdentityPayloadV2.as_str()),
            true,
        );
        return Ok(json_response(StatusCode::OK, body, &headers));
    }
    check_first_acceptance(&authorization, now)?;
    let pre = gate_existing(&state, &collection, &backup_set_id).await?;
    let _ = check_head_and_persist(&state, &collection, &pre)?;
    let mut idempotent = false;
    let mut replace_orphan = false;
    let snapshot_json;
    {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        let latest = latest_catalog(&conn, &collection)?
            .ok_or_else(|| BackupError::internal("latest catalog missing"))?;
        let latest_version = latest.identity_latest.get(&host_id).copied().unwrap_or(0);
        let existing = load_identity(&conn, &backup_set_id, &host_id, identity_version)?;
        if let Some((existing_json, _)) = &existing {
            let existing_snapshot: IdentitySnapshot = serde_json::from_str(existing_json)
                .map_err(|_| BackupError::internal("stored identity snapshot cannot be decoded"))?;
            if existing_snapshot == snapshot {
                idempotent = true;
            } else if latest.identity_ref(&host_id, identity_version).is_some() {
                return Err(conflict(
                    "object_conflict",
                    "identity snapshot is immutable once referenced by a published catalog",
                ));
            } else {
                replace_orphan = true;
            }
        }
        if !idempotent {
            let expected_revision = collection.latest_revision + 1;
            if snapshot.catalog_revision != expected_revision {
                return Err(conflict(
                    "object_catalog_revision_conflict",
                    "identity snapshot catalog_revision must equal latest_revision + 1",
                ));
            }
            if snapshot.identity_version != latest_version + 1 {
                return Err(conflict(
                    "identity_version_conflict",
                    "identity_version must equal the host's current latest + 1",
                ));
            }
            let expected_parent = (latest_version != 0).then_some(latest_version);
            if snapshot.parent_version != expected_parent {
                return Err(conflict(
                    "identity_parent_mismatch",
                    "parent_version must name the current latest (absent for version 1)",
                ));
            }
        }
        if !idempotent && !replace_orphan {
            let count = object_count_in_conn(&conn, "backup_identity_snapshots", &backup_set_id)?;
            if count >= state.config.limits.max_v2_identity_snapshots {
                return Err(conflict(
                    "identity_snapshot_quota_exceeded",
                    "identity snapshot count exceeds max_v2_identity_snapshots",
                ));
            }
        }
        snapshot_json = serde_json::to_string(&snapshot)
            .map_err(|_| BackupError::internal("identity snapshot serialization failed"))?;
        let stored = stored_bytes_in_conn(&conn, &backup_set_id)?;
        let projected = if idempotent {
            stored
        } else {
            let old_bytes = if replace_orphan {
                existing
                    .as_ref()
                    .map(|(json, _)| json.len() as u64)
                    .unwrap_or(0)
            } else {
                0
            };
            stored
                .saturating_sub(old_bytes)
                .saturating_add(snapshot_json.len() as u64)
        };
        if projected > state.config.limits.max_v2_collection_total_bytes {
            return Err(conflict(
                "collection_storage_quota_exceeded",
                "stored bytes would exceed the per-collection quota",
            ));
        }
    }

    let final_bundle = gate_existing(&state, &collection, &backup_set_id).await?;
    enforce_fence(
        pre.state_version,
        pre.audit_id,
        final_bundle.state_version,
        final_bundle.audit_id,
    )?;
    let _ = check_head_and_persist(&state, &collection, &final_bundle)?;
    let mut commit_conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    let tx = commit_conn
        .transaction()
        .map_err(|_| BackupError::internal("transaction failed"))?;
    let result = identity_summary(&snapshot);
    let result_json = serde_json::to_string(&result)
        .map_err(|_| BackupError::internal("result serialization failed"))?;
    let status_code;
    if replace_orphan {
        supersede_object_authorizations(&tx, &backup_set_id, &object_ref)?;
        tx.execute(
            "UPDATE backup_identity_snapshots SET parent_version = ?1, catalog_revision = ?2, \
             created_at = ?3, digest = ?4, size = ?5, object_json = ?6, \
             primary_write_authorization_digest = ?7, received_at = ?8 \
             WHERE backup_set_id = ?9 AND host_id = ?10 AND identity_version = ?11",
            params![
                snapshot.parent_version.map(|value| value as i64),
                i64::try_from(snapshot.catalog_revision)
                    .map_err(|_| BackupError::internal("catalog revision range"))?,
                &snapshot.created_at,
                &snapshot.digest,
                i64::try_from(snapshot.size).map_err(|_| BackupError::internal("size range"))?,
                &snapshot_json,
                &auth_digest,
                now_i64()?,
                &backup_set_id,
                &host_id,
                i64::try_from(identity_version)
                    .map_err(|_| BackupError::internal("version range"))?,
            ],
        )
        .map_err(|_| BackupError::internal("identity snapshot replace failed"))?;
        status_code = StatusCode::OK;
    } else if idempotent {
        status_code = StatusCode::OK;
    } else {
        tx.execute(
            "INSERT INTO backup_identity_snapshots \
             (backup_set_id, host_id, identity_version, parent_version, catalog_revision, \
              created_at, digest, size, object_json, primary_write_authorization_digest, received_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                &backup_set_id,
                &host_id,
                i64::try_from(identity_version)
                    .map_err(|_| BackupError::internal("version range"))?,
                snapshot
                    .parent_version
                    .map(i64::try_from)
                    .transpose()
                    .map_err(|_| BackupError::internal("parent version range"))?,
                i64::try_from(snapshot.catalog_revision)
                    .map_err(|_| BackupError::internal("revision range"))?,
                &snapshot.created_at,
                &snapshot.digest,
                i64::try_from(snapshot.size)
                    .map_err(|_| BackupError::internal("size range"))?,
                &snapshot_json,
                &auth_digest,
                now_i64()?,
            ],
        )
        .map_err(|_| BackupError::internal("identity snapshot insert failed"))?;
        status_code = StatusCode::CREATED;
    }
    set_classification(
        &tx,
        &backup_set_id,
        "current",
        Some(final_bundle.state_version),
        Some(final_bundle.audit_id),
        None,
    )?;
    insert_write_authorization(
        &tx,
        &backup_set_id,
        &auth_digest,
        &authorization.nonce,
        BackupCapability::Writer.as_str(),
        "PUT",
        &target,
        BackupPayloadClass::IdentityPayloadV2.as_str(),
        &object_ref,
        authorization.body_digest.as_deref().unwrap_or_default(),
        &write_authorization_json(&authorization)?,
        status_code.as_u16(),
        &result_json,
        if idempotent {
            "accepted_idempotent"
        } else {
            "accepted_write"
        },
        true,
    )?;
    tx.commit()
        .map_err(|_| BackupError::internal("transaction commit failed"))?;
    let class = BackupPayloadClass::IdentityPayloadV2.as_str();
    let headers = object_headers("current", Some(&auth_digest), Some(class), false);
    Ok(json_response(status_code, result, &headers))
}

fn object_count_in_conn(
    conn: &rusqlite::Connection,
    table: &str,
    backup_set_id: &str,
) -> Result<u64, BackupError> {
    let tx = conn
        .unchecked_transaction()
        .map_err(|_| BackupError::internal("transaction failed"))?;
    object_count(&tx, table, backup_set_id)
}

fn stored_bytes_in_conn(
    conn: &rusqlite::Connection,
    backup_set_id: &str,
) -> Result<u64, BackupError> {
    stored_bytes_tx(conn, backup_set_id)
}

#[allow(clippy::too_many_arguments)]
async fn put_private_block(
    State(state): State<Arc<BackupState>>,
    Path((backup_set_id, date, sequence)): Path<(String, String, String)>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
    body: Bytes,
) -> Result<Response, BackupError> {
    reject_legacy_headers(&headers)?;
    no_query(query.as_deref())?;
    validate_backup_id(&backup_set_id)?;
    let sequence = sequence
        .parse::<u64>()
        .map_err(|_| BackupError::invalid("sequence must be an integer"))?;
    let target = request_target(&uri);
    let now = now_unix();
    let authorization = parse_authorization_header(&headers)?;
    validate_authorization(&authorization, false)?;
    if authorization.backup_set_id != backup_set_id {
        return Err(v2_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_authorization",
            "authorization backup_set_id does not equal the path",
        ));
    }
    require_request(&authorization, BackupHttpMethod::Put, &target)?;
    require_json_content_type(&headers)?;
    if body.len() as u64 > state.config.limits.max_v2_private_block_bytes {
        return Err(v2_error(
            StatusCode::PAYLOAD_TOO_LARGE,
            "private_block_too_large",
            "private block body exceeds max_v2_private_block_bytes",
        ));
    }
    let raw_value = parse_strict_value(&body)?;
    let block = parse_private_bytes(&body)?;
    if block.date != date || block.sequence != sequence {
        return Err(conflict(
            "object_path_mismatch",
            "private block date/sequence must equal the path",
        ));
    }
    let object_ref = private_data_block_ref(&backup_set_id, &date, sequence);
    verify_write(
        &authorization,
        BackupHttpMethod::Put,
        &target,
        BackupPayloadClass::PrivateBlock,
        &object_ref,
        &raw_value,
    )?;
    let auth_digest = auth_digest(&authorization)?;
    let lock = state.collection_lock(&backup_set_id).await;
    let _guard = lock.lock().await;
    let collection = load_collection_for_request(&state, &backup_set_id)?;
    verify_with_binding(&authorization, &collection.authorization)?;
    let capability = authorization.capability.ok_or_else(|| {
        v2_error(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_authorization",
            "capability is required",
        )
    })?;
    let signer = capability_signer(&collection.authorization, capability)?.to_string();
    state.rate_limit(&signer, now)?;
    if collection.state == "historical" {
        return Err(v2_error(
            StatusCode::GONE,
            "collection_archived",
            "collection is historical/archived for writes",
        ));
    }
    if block.backup_set_id != backup_set_id
        || collection
            .authorization
            .person_id
            .as_ref()
            .is_none_or(|person| block.person_id != *person)
    {
        return Err(conflict(
            "collection_binding_mismatch",
            "private block backup_set_id/person_id does not match the binding",
        ));
    }
    if collection.latest_revision == 0 {
        return Err(conflict(
            "collection_not_current",
            "private objects require a published first catalog and anchored head",
        ));
    }
    let nonce_record = {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        load_nonce(&conn, &backup_set_id, &authorization.nonce)?
    };
    if let Some(record) = nonce_record {
        if record.authorization_digest != auth_digest {
            return Err(conflict(
                "authorization_nonce_reused",
                "authorization nonce was accepted for a different authorization",
            ));
        }
        let stored = {
            let conn = state
                .db
                .lock()
                .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
            load_write_authorization(&conn, &backup_set_id, &auth_digest)?
        }
        .ok_or_else(|| {
            conflict(
                "authorization_conflict",
                "nonce ledger entry has no matching committed write authorization",
            )
        })?;
        if !stored.active {
            return Err(conflict(
                "object_conflict",
                "superseded orphan authorization can no longer replay success",
            ));
        }
        let pre = gate_existing(&state, &collection, &backup_set_id).await?;
        let _ = check_head_and_persist(&state, &collection, &pre)?;
        let final_bundle = gate_existing(&state, &collection, &backup_set_id).await?;
        enforce_fence(
            pre.state_version,
            pre.audit_id,
            final_bundle.state_version,
            final_bundle.audit_id,
        )?;
        let _ = check_head_and_persist(&state, &collection, &final_bundle)?;
        {
            let conn = state
                .db
                .lock()
                .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
            set_classification(
                &conn,
                &backup_set_id,
                "current",
                Some(final_bundle.state_version),
                Some(final_bundle.audit_id),
                None,
            )?;
        }
        let body: Value = serde_json::from_str(&stored.result_body_json)
            .map_err(|_| BackupError::internal("stored result JSON cannot be decoded"))?;
        let headers = object_headers(
            "current",
            Some(&auth_digest),
            Some(BackupPayloadClass::PrivateBlock.as_str()),
            true,
        );
        return Ok(json_response(StatusCode::OK, body, &headers));
    }
    check_first_acceptance(&authorization, now)?;
    let pre = gate_existing(&state, &collection, &backup_set_id).await?;
    let _ = check_head_and_persist(&state, &collection, &pre)?;
    let mut idempotent = false;
    let mut replace_orphan = false;
    let block_json;
    {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        let latest = latest_catalog(&conn, &collection)?
            .ok_or_else(|| BackupError::internal("latest catalog missing"))?;
        let existing = load_private(&conn, &backup_set_id, &date, sequence)?;
        if let Some((existing_json, _)) = &existing {
            let existing_block: PrivateDataBlock = serde_json::from_str(existing_json)
                .map_err(|_| BackupError::internal("stored private block cannot be decoded"))?;
            if existing_block == block {
                idempotent = true;
            } else if latest.private_block_ref(&date, sequence).is_some() {
                return Err(conflict(
                    "object_conflict",
                    "private block is immutable once referenced by a published catalog",
                ));
            } else {
                replace_orphan = true;
            }
        }
        if !idempotent {
            let expected_revision = collection.latest_revision + 1;
            if block.catalog_revision != expected_revision {
                return Err(conflict(
                    "object_catalog_revision_conflict",
                    "private block catalog_revision must equal latest_revision + 1",
                ));
            }
            let max_sequence = latest
                .private_blocks
                .iter()
                .filter(|entry| entry.date == date)
                .map(|entry| entry.sequence)
                .max()
                .unwrap_or(0);
            if block.sequence <= max_sequence {
                return Err(conflict(
                    "private_sequence_conflict",
                    "private block sequence must increase monotonically for its date",
                ));
            }
            if latest
                .private_blocks
                .iter()
                .any(|entry| entry.date == date && entry.timezone != block.timezone)
            {
                return Err(conflict(
                    "private_timezone_mismatch",
                    "private block timezone does not match the date's existing timezone",
                ));
            }
        }
        if !idempotent && !replace_orphan {
            let count = object_count_in_conn(&conn, "backup_private_blocks", &backup_set_id)?;
            if count >= state.config.limits.max_v2_private_blocks {
                return Err(conflict(
                    "private_block_quota_exceeded",
                    "private block count exceeds max_v2_private_blocks",
                ));
            }
        }
        block_json = serde_json::to_string(&block)
            .map_err(|_| BackupError::internal("private block serialization failed"))?;
        let stored = stored_bytes_in_conn(&conn, &backup_set_id)?;
        let projected = if idempotent {
            stored
        } else {
            let old_bytes = if replace_orphan {
                existing
                    .as_ref()
                    .map(|(json, _)| json.len() as u64)
                    .unwrap_or(0)
            } else {
                0
            };
            stored
                .saturating_sub(old_bytes)
                .saturating_add(block_json.len() as u64)
        };
        if projected > state.config.limits.max_v2_collection_total_bytes {
            return Err(conflict(
                "collection_storage_quota_exceeded",
                "stored bytes would exceed the per-collection quota",
            ));
        }
    }

    let final_bundle = gate_existing(&state, &collection, &backup_set_id).await?;
    enforce_fence(
        pre.state_version,
        pre.audit_id,
        final_bundle.state_version,
        final_bundle.audit_id,
    )?;
    let _ = check_head_and_persist(&state, &collection, &final_bundle)?;
    let mut commit_conn = state
        .db
        .lock()
        .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
    let tx = commit_conn
        .transaction()
        .map_err(|_| BackupError::internal("transaction failed"))?;
    let result = private_summary(&block);
    let result_json = serde_json::to_string(&result)
        .map_err(|_| BackupError::internal("result serialization failed"))?;
    let status_code;
    if replace_orphan {
        supersede_object_authorizations(&tx, &backup_set_id, &object_ref)?;
        tx.execute(
            "UPDATE backup_private_blocks SET timezone = ?1, catalog_revision = ?2, \
             created_at = ?3, digest = ?4, size = ?5, object_json = ?6, \
             primary_write_authorization_digest = ?7, received_at = ?8 \
             WHERE backup_set_id = ?9 AND date = ?10 AND sequence = ?11",
            params![
                &block.timezone,
                i64::try_from(block.catalog_revision)
                    .map_err(|_| BackupError::internal("catalog revision range"))?,
                &block.created_at,
                &block.digest,
                i64::try_from(block.size).map_err(|_| BackupError::internal("size range"))?,
                &block_json,
                &auth_digest,
                now_i64()?,
                &backup_set_id,
                &date,
                i64::try_from(sequence).map_err(|_| BackupError::internal("sequence range"))?,
            ],
        )
        .map_err(|_| BackupError::internal("private block replace failed"))?;
        status_code = StatusCode::OK;
    } else if idempotent {
        status_code = StatusCode::OK;
    } else {
        tx.execute(
            "INSERT INTO backup_private_blocks \
             (backup_set_id, date, sequence, timezone, catalog_revision, created_at, digest, size, \
              object_json, primary_write_authorization_digest, received_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                &backup_set_id,
                &date,
                i64::try_from(sequence).map_err(|_| BackupError::internal("sequence range"))?,
                &block.timezone,
                i64::try_from(block.catalog_revision)
                    .map_err(|_| BackupError::internal("catalog revision range"))?,
                &block.created_at,
                &block.digest,
                i64::try_from(block.size).map_err(|_| BackupError::internal("size range"))?,
                &block_json,
                &auth_digest,
                now_i64()?,
            ],
        )
        .map_err(|_| BackupError::internal("private block insert failed"))?;
        status_code = StatusCode::CREATED;
    }
    set_classification(
        &tx,
        &backup_set_id,
        "current",
        Some(final_bundle.state_version),
        Some(final_bundle.audit_id),
        None,
    )?;
    insert_write_authorization(
        &tx,
        &backup_set_id,
        &auth_digest,
        &authorization.nonce,
        BackupCapability::Writer.as_str(),
        "PUT",
        &target,
        BackupPayloadClass::PrivateBlock.as_str(),
        &object_ref,
        authorization.body_digest.as_deref().unwrap_or_default(),
        &write_authorization_json(&authorization)?,
        status_code.as_u16(),
        &result_json,
        if idempotent {
            "accepted_idempotent"
        } else {
            "accepted_write"
        },
        true,
    )?;
    tx.commit()
        .map_err(|_| BackupError::internal("transaction commit failed"))?;
    let headers = object_headers(
        "current",
        Some(&auth_digest),
        Some(BackupPayloadClass::PrivateBlock.as_str()),
        false,
    );
    Ok(json_response(status_code, result, &headers))
}
