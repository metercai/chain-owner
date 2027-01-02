//! Immutable collection binding acceptance and capability-only binding fetches.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{OriginalUri, Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::get;
use did_sdk::backup_authorization::BackupAuthorization;
use did_sdk::host_lifecycle::HostCurrentnessBundle;
use serde_json::{Map, Value};

use crate::authorization::{
    capability_signer, check_first_acceptance, parse_authorization_header, parse_binding_body,
    require_binding_probe, validate_authorization, validate_binding, verify_with_binding,
};
use crate::currentness::{
    HeadGate, compare_binding, current_gate, enforce_fence, head_gate, observe,
};
use crate::error::BackupError;
use crate::http::{
    AUTHORIZATION_HEADER, json_response, no_query, object_headers, require_json_content_type,
};
use crate::legacy::reject_legacy_headers;
use crate::store::{
    Collection, binding_value, insert_binding, legacy_collection_exists, load_collection,
    load_nonce, mark_host_collections_historical, set_classification,
};
use crate::{BackupState, now_unix, request_target, validate_backup_id};

/// Collection binding and binding-fetch routes.
pub(crate) fn router() -> Router<Arc<BackupState>> {
    Router::new().route(
        "/person-backups/{backup_set_id}/binding",
        get(get_binding).post(post_binding),
    )
}

fn binding_body(collection: &Collection, include_latest: bool) -> Result<Value, BackupError> {
    let mut map = Map::new();
    map.insert("authorization".to_string(), binding_value(collection)?);
    map.insert(
        "collection_binding_digest".to_string(),
        Value::String(collection.binding_digest.clone()),
    );
    map.insert(
        "collection_state".to_string(),
        Value::String(collection.state.clone()),
    );
    map.insert(
        "last_verified_state_version".to_string(),
        Value::from(collection.last_verified_state_version),
    );
    map.insert(
        "last_verified_audit_id".to_string(),
        Value::from(collection.last_verified_audit_id),
    );
    if include_latest {
        map.insert(
            "latest_catalog_revision".to_string(),
            Value::from(collection.latest_revision),
        );
        if let Some(digest) = &collection.latest_digest {
            map.insert(
                "latest_catalog_digest".to_string(),
                Value::String(digest.clone()),
            );
        }
    }
    Ok(Value::Object(map))
}

fn get_binding_query_error() -> BackupError {
    BackupError::invalid("route accepts no query parameters")
}

fn mark_historical(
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

async fn observe_binding(
    state: &Arc<BackupState>,
    authorization: &BackupAuthorization,
) -> crate::currentness::Currentness {
    let host_id = authorization.host_id.as_deref().unwrap_or_default();
    let hkb = authorization
        .host_key_binding_hash
        .as_deref()
        .unwrap_or_default();
    let hia = authorization.hia_id.as_deref().unwrap_or_default();
    let person_id = authorization
        .person_id
        .as_ref()
        .map(|id| id.as_str())
        .unwrap_or_default();
    observe(state.chain.as_ref(), person_id, host_id, hkb, hia).await
}

async fn get_binding(
    State(state): State<Arc<BackupState>>,
    Path(backup_set_id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<Response, BackupError> {
    reject_legacy_headers(&headers)?;
    no_query(query.as_deref()).map_err(|_| get_binding_query_error())?;
    validate_backup_id(&backup_set_id)?;
    let target = request_target(&uri);
    let authorization = parse_authorization_header(&headers)?;
    validate_authorization(&authorization, false)?;
    if authorization.backup_set_id != backup_set_id {
        return Err(BackupError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_authorization",
            "authorization backup_set_id does not equal the binding path",
        ));
    }
    let collection = {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        let collection = load_collection(&conn, &backup_set_id)?;
        if collection.is_none() && legacy_collection_exists(&conn, &backup_set_id)? {
            return Err(BackupError::new(
                StatusCode::GONE,
                "legacy_collection_retired",
                "legacy unbound collection is not accepted",
            ));
        }
        collection.ok_or_else(|| {
            BackupError::new(
                StatusCode::NOT_FOUND,
                "collection_binding_not_found",
                "no binding exists for this collection",
            )
        })?
    };
    require_binding_probe(&authorization, &target)?;
    verify_with_binding(&authorization, &collection.authorization)?;
    let capability = authorization.capability.ok_or_else(|| {
        BackupError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_authorization",
            "binding_probe capability is required",
        )
    })?;
    let signer = capability_signer(&collection.authorization, capability)?;
    let now = now_unix();
    state.rate_limit(signer, now)?;
    let digest = authorization.authorization_digest().map_err(|_| {
        BackupError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "cannot compute authorization digest",
        )
    })?;
    {
        let mut conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        let tx = conn
            .transaction()
            .map_err(|_| BackupError::internal("transaction failed"))?;
        if load_nonce(&tx, &backup_set_id, &authorization.nonce)?.is_some() {
            return Err(BackupError::new(
                StatusCode::CONFLICT,
                "authorization_nonce_reused",
                "binding_probe read nonce was already used",
            ));
        }
        check_first_acceptance(&authorization, now)?;
        crate::store::insert_nonce(
            &tx,
            &backup_set_id,
            &authorization.nonce,
            &digest,
            "binding_probe",
            "read_ok",
        )?;
        tx.commit()
            .map_err(|_| BackupError::internal("transaction commit failed"))?;
    }
    let headers = object_headers(&collection.state, None, None, false);
    Ok(json_response(
        StatusCode::OK,
        binding_body(&collection, true)?,
        &headers,
    ))
}

async fn post_binding(
    State(state): State<Arc<BackupState>>,
    Path(backup_set_id): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, BackupError> {
    reject_legacy_headers(&headers)?;
    no_query(query.as_deref()).map_err(|_| {
        BackupError::invalid("collection binding route accepts no query parameters")
    })?;
    validate_backup_id(&backup_set_id)?;
    if headers.contains_key(AUTHORIZATION_HEADER) {
        return Err(BackupError::invalid(
            "POST binding accepts the authorization only as its JSON body",
        ));
    }
    require_json_content_type(&headers)?;
    let authorization = parse_binding_body(&body)?;
    validate_binding(&authorization)?;
    if authorization.backup_set_id != backup_set_id {
        return Err(BackupError::new(
            StatusCode::CONFLICT,
            "collection_binding_mismatch",
            "binding backup_set_id does not equal the path",
        ));
    }
    let host_id = authorization.host_id.clone().ok_or_else(|| {
        BackupError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "invalid_collection_binding",
            "host_id is required",
        )
    })?;
    let now = now_unix();
    state.rate_limit(&host_id, now)?;
    let binding_digest = authorization.collection_binding_digest().map_err(|_| {
        BackupError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "cannot compute binding digest",
        )
    })?;
    let binding_json = serde_json::to_string(&authorization).map_err(|_| {
        BackupError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "cannot serialize binding",
        )
    })?;
    let lock = state.collection_lock(&backup_set_id).await;
    let _guard = lock.lock().await;
    let existing = {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        load_collection(&conn, &backup_set_id)?
    };
    if let Some(collection) = existing {
        if collection.authorization != authorization {
            return Err(BackupError::new(
                StatusCode::CONFLICT,
                "collection_binding_conflict",
                "a different collection binding already exists for this handle",
            ));
        }
        if collection.state == "historical" {
            return Err(BackupError::new(
                StatusCode::GONE,
                "collection_archived",
                "collection is historical/archived for writes",
            ));
        }
        let replay_host_id = collection.authorization.host_id.clone().unwrap_or_default();
        let pre = match current_gate(
            observe_binding(&state, &collection.authorization).await,
            true,
        ) {
            Ok(bundle) => bundle,
            Err(failure) => {
                if failure.terminal {
                    mark_historical(
                        &state,
                        &replay_host_id,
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
            pre.state_version,
            pre.audit_id,
        )?;
        if compare_binding(&collection.authorization, &pre).is_err() {
            mark_historical(
                &state,
                &replay_host_id,
                Some(pre.state_version),
                Some(pre.audit_id),
                "binding_generation_mismatch",
            )?;
            return Err(BackupError::new(
                StatusCode::GONE,
                "collection_archived",
                "collection authority generation is historical",
            ));
        }
        // A success replay is still a currentness gate: use a second fresh nonce at the commit
        // boundary, advance the fence and persist the observed classification without touching
        // immutable binding fields.
        let final_bundle = match current_gate(
            observe_binding(&state, &collection.authorization).await,
            true,
        ) {
            Ok(bundle) => bundle,
            Err(failure) => {
                if failure.terminal {
                    mark_historical(
                        &state,
                        &replay_host_id,
                        failure.state_version,
                        failure.audit_id,
                        failure.reason,
                    )?;
                }
                return Err(failure.error);
            }
        };
        enforce_fence(
            pre.state_version,
            pre.audit_id,
            final_bundle.state_version,
            final_bundle.audit_id,
        )?;
        if compare_binding(&collection.authorization, &final_bundle).is_err() {
            mark_historical(
                &state,
                &replay_host_id,
                Some(final_bundle.state_version),
                Some(final_bundle.audit_id),
                "binding_generation_mismatch",
            )?;
            return Err(BackupError::new(
                StatusCode::GONE,
                "collection_archived",
                "collection authority generation is historical",
            ));
        }
        let gate = head_gate(
            &final_bundle,
            &backup_set_id,
            collection.latest_revision,
            collection.latest_digest.as_deref(),
        );
        let classification = match gate {
            HeadGate::Exact => "current",
            HeadGate::FirstAllowed => "provisional",
            _ if collection.latest_revision == 0 => "provisional",
            _ => "inactive",
        };
        {
            let mut conn = state
                .db
                .lock()
                .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
            let tx = conn
                .transaction()
                .map_err(|_| BackupError::internal("transaction failed"))?;
            set_classification(
                &tx,
                &backup_set_id,
                classification,
                Some(final_bundle.state_version),
                Some(final_bundle.audit_id),
                None,
            )?;
            tx.commit()
                .map_err(|_| BackupError::internal("transaction commit failed"))?;
        }
        let refreshed = {
            let conn = state
                .db
                .lock()
                .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
            load_collection(&conn, &backup_set_id)?
        }
        .ok_or_else(|| BackupError::internal("bound collection disappeared"))?;
        if refreshed.state == "historical" {
            return Err(BackupError::new(
                StatusCode::GONE,
                "collection_archived",
                "collection is historical/archived for writes",
            ));
        }
        let headers = object_headers(&refreshed.state, None, None, false);
        return Ok(json_response(
            StatusCode::OK,
            binding_body(&refreshed, false)?,
            &headers,
        ));
    }

    {
        let conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        if legacy_collection_exists(&conn, &backup_set_id)? {
            return Err(BackupError::new(
                StatusCode::GONE,
                "legacy_collection_retired",
                "legacy unbound collection is not accepted",
            ));
        }
    }
    check_first_acceptance(&authorization, now)?;
    let pre = match current_gate(observe_binding(&state, &authorization).await, false) {
        Ok(bundle) => bundle,
        Err(failure) => {
            if failure.terminal {
                mark_historical(
                    &state,
                    &host_id,
                    failure.state_version,
                    failure.audit_id,
                    failure.reason,
                )?;
            }
            return Err(failure.error);
        }
    };
    compare_new_binding(&authorization, &pre)?;
    let final_bundle = match current_gate(observe_binding(&state, &authorization).await, false) {
        Ok(bundle) => bundle,
        Err(failure) => {
            if failure.terminal {
                mark_historical(
                    &state,
                    &host_id,
                    failure.state_version,
                    failure.audit_id,
                    failure.reason,
                )?;
            }
            return Err(failure.error);
        }
    };
    enforce_fence(
        pre.state_version,
        pre.audit_id,
        final_bundle.state_version,
        final_bundle.audit_id,
    )?;
    compare_new_binding(&authorization, &final_bundle)?;
    {
        let mut conn = state
            .db
            .lock()
            .map_err(|_| BackupError::internal("backup store lock poisoned"))?;
        let tx = conn
            .transaction()
            .map_err(|_| BackupError::internal("transaction failed"))?;
        insert_binding(
            &tx,
            &authorization,
            &binding_json,
            &binding_digest,
            final_bundle.state_version,
            final_bundle.audit_id,
            "collection_binding",
        )?;
        tx.commit()
            .map_err(|_| BackupError::internal("transaction commit failed"))?;
    }
    let collection = Collection {
        authorization,
        binding_json,
        binding_digest,
        state: "provisional".to_string(),
        latest_revision: 0,
        latest_digest: None,
        last_verified_state_version: final_bundle.state_version,
        last_verified_audit_id: final_bundle.audit_id,
    };
    let headers = object_headers(&collection.state, None, None, false);
    Ok(json_response(
        StatusCode::CREATED,
        binding_body(&collection, false)?,
        &headers,
    ))
}

fn compare_new_binding(
    authorization: &BackupAuthorization,
    bundle: &HostCurrentnessBundle,
) -> Result<(), BackupError> {
    match compare_binding(authorization, bundle) {
        Ok(()) => Ok(()),
        Err("pcs_epoch") => Err(BackupError::new(
            StatusCode::CONFLICT,
            "pcs_epoch_mismatch",
            "submitted PCS epoch differs from the fresh bundle",
        )),
        Err("pcs_state_digest") => Err(BackupError::new(
            StatusCode::CONFLICT,
            "pcs_state_digest_mismatch",
            "submitted PCS state digest differs from the fresh bundle",
        )),
        Err("host_binding") => Err(BackupError::new(
            StatusCode::CONFLICT,
            "host_binding_mismatch",
            "submitted Host/HKB/HIA/A/R differs from the fresh bundle",
        )),
        Err(_) => Err(BackupError::new(
            StatusCode::CONFLICT,
            "collection_binding_mismatch",
            "binding fields disagree with the fresh bundle",
        )),
    }
}
