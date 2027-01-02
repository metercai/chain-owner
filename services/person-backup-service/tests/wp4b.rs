mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{
    A_SEED, CATALOG_CREATED_AT, ChainMode, HOST_SEED, PERSON_ID, R_SEED, TestApp,
    chain_fixture_with, fresh_nonce, now_unix,
};
use did_sdk::PersonId;
use did_sdk::backup_authorization::{
    BackupAuthorization, BackupCapability, BackupHttpMethod, BackupPayloadClass,
};
use did_sdk::backup_v2::{IdentityPayloadV2, RecoveryAuthoritySeed, catalog_object_ref};
use did_sdk::keyvault_core::sd::base64url_encode;
use serde_json::{Value, json};
use tower::ServiceExt;

fn auth_header(authorization: &BackupAuthorization) -> String {
    base64url_encode(&serde_json::to_vec(authorization).unwrap())
}

async fn bind_and_first_catalog(app: &TestApp) {
    let binding = app.bind().await;
    assert_eq!(binding.status, StatusCode::CREATED, "{:?}", binding.body);
    let catalog = app.put_catalog(&app.initial_catalog, "", "PUT").await;
    assert_eq!(catalog.status, StatusCode::CREATED, "{:?}", catalog.body);
    let digest = app.initial_catalog.catalog_digest().unwrap();
    app.chain
        .set_head(Some(&app.binding.backup_set_id), 1, &digest);
}

async fn sign_catalog(
    app: &TestApp,
    catalog: &did_sdk::backup_v2::BackupCatalog,
) -> did_sdk::backup_v2::BackupCatalog {
    let mut catalog = catalog.clone();
    let signature = app
        .material
        .sign_writer_request(&catalog.owner_signing_input().unwrap());
    catalog
        .seal(&app.material.writer_authority(), &signature)
        .unwrap();
    catalog
}

async fn identity_payload(app: &TestApp) -> IdentityPayloadV2 {
    IdentityPayloadV2 {
        profile: did_sdk::backup_v2::PERSON_BACKUP_IDENTITY_PAYLOAD_V2_PROFILE.to_string(),
        backup_set_id: app.binding.backup_set_id.clone(),
        person_id: PersonId::parse(PERSON_ID).unwrap(),
        host_id: app.binding.host_id.clone().unwrap(),
        identity_version: 1,
        parent_version: None,
        created_at: CATALOG_CREATED_AT.to_string(),
        person_control_state: app.chain.pcs(),
        recovery_authority_seed: RecoveryAuthoritySeed::from_seed_bytes(R_SEED),
    }
}

#[tokio::test]
async fn binding_immutability_probe_and_no_chain_reads() {
    let app = TestApp::new().await;
    assert_eq!(app.bind().await.status, StatusCode::CREATED);
    let replay = app.bind().await;
    assert_eq!(replay.status, StatusCode::OK, "{:?}", replay.body);
    assert_eq!(replay.body["collection_state"], "provisional");

    let mut different = app.binding.clone();
    different.nonce = fresh_nonce();
    different.issued_at = now_unix();
    different.catalog_created_at = Some("2027-01-02T00:00:01Z".to_string());
    different.person_authority_signature = None;
    different.host_key_signature = None;
    let different = different
        .sign_person_authority(&A_SEED)
        .unwrap()
        .sign_host_key(&HOST_SEED)
        .unwrap();
    let response = app
        .send(
            Request::builder()
                .method("POST")
                .uri(app.binding_target())
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&different).unwrap()))
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::CONFLICT);
    assert_eq!(response.body["error"], "collection_binding_conflict");

    let hits = app.chain.currentness_hits();
    let probe = app.probe_authorization(BackupCapability::Reader);
    let target = app.binding_target();
    let result = app
        .send(app.sign_request(&probe, "GET", &target, None))
        .await;
    assert_eq!(result.status, StatusCode::OK, "{:?}", result.body);
    assert_eq!(
        result.body["authorization"],
        serde_json::to_value(&app.binding).unwrap()
    );
    assert_eq!(result.body["collection_binding_digest"], app.binding_digest);
    assert_eq!(app.chain.currentness_hits(), hits);
    let replay = app
        .send(app.sign_request(&probe, "GET", &target, None))
        .await;
    assert_eq!(replay.status, StatusCode::CONFLICT);
    assert_eq!(replay.body["error"], "authorization_nonce_reused");
}

#[tokio::test]
async fn authorization_shapes_missing_headers_and_stale() {
    let app = TestApp::new().await;
    assert_eq!(app.bind().await.status, StatusCode::CREATED);

    let target = format!("/person-backups/{}/catalog", app.binding.backup_set_id);
    let response = app
        .send(
            Request::builder()
                .method("GET")
                .uri(&target)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(response.body["error"], "missing_authorization");

    let mut auth = app.read_authorization(&target, BackupCapability::Reader);
    auth.capability_signature = Some("00".repeat(64));
    let response = app
        .send(app.sign_request(&auth, "GET", &target, None))
        .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(response.body["error"], "invalid_authorization_signature");

    let mut stale = app.read_authorization(&target, BackupCapability::Reader);
    stale.issued_at = now_unix() - 301;
    stale.capability_signature = None;
    let stale = stale.sign_capability_with_material(&app.material).unwrap();
    let response = app
        .send(app.sign_request(&stale, "GET", &target, None))
        .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(response.body["error"], "authorization_stale");

    let mut wrong_target = app.read_authorization(&target, BackupCapability::Reader);
    wrong_target.target = Some(format!("{target}/other"));
    wrong_target.capability_signature = None;
    let wrong_target = wrong_target
        .sign_capability_with_material(&app.material)
        .unwrap();
    let response = app
        .send(app.sign_request(&wrong_target, "GET", &target, None))
        .await;
    assert_eq!(response.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(response.body["error"], "invalid_authorization");
}

#[tokio::test]
async fn catalog_head_idempotency_replay_and_poisoned_high_water() {
    let app = TestApp::new().await;
    assert_eq!(app.bind().await.status, StatusCode::CREATED);
    let target = format!("/person-backups/{}/catalog", app.binding.backup_set_id);
    let value = serde_json::to_value(&app.initial_catalog).unwrap();
    let object_ref = catalog_object_ref(&app.binding.backup_set_id, 1);
    let first_auth = app.request_authorization(
        BackupHttpMethod::Put,
        &target,
        Some(BackupPayloadClass::Catalog),
        Some(&object_ref),
        Some(&value),
        BackupCapability::Writer,
        true,
        false,
    );
    let response = app
        .send(app.sign_request(&first_auth, "PUT", &target, Some(&value)))
        .await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
    assert_eq!(
        response
            .headers
            .get("x-person-backup-collection-state")
            .unwrap(),
        "provisional"
    );

    // A second authorization at L=1 is refused until the App anchors the exact head.
    let second = app.put_catalog(&app.initial_catalog, "", "PUT").await;
    assert_eq!(second.status, StatusCode::CONFLICT, "{:?}", second.body);
    assert_eq!(second.body["error"], "collection_not_current");

    let digest = app.initial_catalog.catalog_digest().unwrap();
    app.chain
        .set_head(Some(&app.binding.backup_set_id), 1, &digest);
    let hits = app.chain.currentness_hits();
    let response = app
        .send(app.sign_request(&first_auth, "PUT", &target, Some(&value)))
        .await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);
    assert_eq!(app.chain.currentness_hits(), hits + 2);
    assert_eq!(
        response.headers.get("x-person-backup-replay").unwrap(),
        "true"
    );
    assert_eq!(
        response
            .headers
            .get("x-person-backup-collection-state")
            .unwrap(),
        "current"
    );

    // Build and upload a v2 identity object under the anchored head, then publish catalog 2.
    let payload = identity_payload(&app).await;
    let snapshot = app
        .initial_catalog
        .seal_identity_payload_v2(&app.material, &payload)
        .unwrap();
    let response = app.put_identity(&snapshot).await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
    assert_eq!(
        response
            .headers
            .get("x-person-backup-payload-class")
            .unwrap(),
        "aimail.person-backup.identity-payload/v2"
    );
    let next = sign_catalog(
        &app,
        &app.initial_catalog
            .append_identity_snapshot(&snapshot)
            .unwrap(),
    )
    .await;
    let response = app.publish_catalog(&next).await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
    assert_eq!(
        response
            .headers
            .get("x-person-backup-collection-state")
            .unwrap(),
        "inactive"
    );
    let digest2 = next.catalog_digest().unwrap();

    // Exact replay returns 409 collection_not_current until the new head is anchored.
    let value2 = serde_json::to_value(&next).unwrap();
    let target = format!(
        "/person-backups/{}/catalog/publish",
        app.binding.backup_set_id
    );
    let object_ref2 = catalog_object_ref(&app.binding.backup_set_id, 2);
    let second_auth = app.request_authorization(
        BackupHttpMethod::Post,
        &target,
        Some(BackupPayloadClass::Catalog),
        Some(&object_ref2),
        Some(&value2),
        BackupCapability::Writer,
        true,
        false,
    );
    app.chain
        .set_head(Some(&app.binding.backup_set_id), 1, &digest);
    let replay = app
        .send(app.sign_request(&second_auth, "POST", &target, Some(&value2)))
        .await;
    assert_eq!(replay.status, StatusCode::CONFLICT);
    assert_eq!(replay.body["error"], "backup_head_not_anchored");

    app.chain
        .set_head(Some(&app.binding.backup_set_id), 2, &digest2);
    let response = app
        .send(app.sign_request(&second_auth, "POST", &target, Some(&value2)))
        .await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);
    assert_eq!(
        response
            .headers
            .get("x-person-backup-collection-state")
            .unwrap(),
        "current"
    );

    // HostKey-only ahead-of-service head poisons the collection without changing service L.
    let bogus = format!("blake2b:{}", "99".repeat(32));
    app.chain
        .set_head(Some(&app.binding.backup_set_id), 3, &bogus);
    let rejected = app.put_catalog(&next, "", "PUT").await;
    assert_eq!(rejected.status, StatusCode::CONFLICT, "{:?}", rejected.body);
    assert_eq!(rejected.body["error"], "backup_head_mismatch");
    let probe = app.probe_authorization(BackupCapability::Reader);
    let binding = app
        .send(app.sign_request(&probe, "GET", &app.binding_target(), None))
        .await;
    assert_eq!(binding.body["collection_state"], "inactive");

    app.chain
        .set_head(Some(&app.binding.backup_set_id), 1, &digest);
    let rejected = app.put_catalog(&next, "", "PUT").await;
    assert_eq!(rejected.status, StatusCode::CONFLICT, "{:?}", rejected.body);
    assert_eq!(rejected.body["error"], "backup_head_not_anchored");

    // Switching the PCS to another collection makes this collection inactive, but returning at
    // the service's exact local high-water/head makes an idempotent authorization succeed.
    let other = base64url_encode(&[0x77u8; 32]);
    app.chain.set_head(Some(&other), 1, &bogus);
    let rejected = app.put_catalog(&next, "", "PUT").await;
    assert_eq!(rejected.status, StatusCode::CONFLICT, "{:?}", rejected.body);
    assert_eq!(rejected.body["error"], "collection_not_current");
    app.chain
        .set_head(Some(&app.binding.backup_set_id), 2, &digest2);
    let accepted = app.publish_catalog(&next).await;
    assert_eq!(accepted.status, StatusCode::OK, "{:?}", accepted.body);
    assert_eq!(
        accepted
            .headers
            .get("x-person-backup-collection-state")
            .unwrap(),
        "current"
    );
}

#[tokio::test]
async fn revoked_hia_maps_to_terminal_archive_and_reads_survive_offline() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    let detail = app.get_catalog(None).await;
    assert_eq!(detail.status, StatusCode::OK, "{:?}", detail.body);

    app.chain.set_mode(ChainMode::HiaRevoked);
    let rejected = app.put_catalog(&app.initial_catalog, "", "PUT").await;
    assert_eq!(rejected.status, StatusCode::GONE, "{:?}", rejected.body);
    assert_eq!(rejected.body["error"], "collection_archived");
    // The valid signed revoked-HIA bundle is terminal evidence by itself; the lifecycle
    // endpoint must not be consulted for this case.
    assert_eq!(app.chain.lifecycle_hits(), 0);

    let hits = app.chain.currentness_hits();
    let read = app.get_catalog(None).await;
    assert_eq!(read.status, StatusCode::OK, "{:?}", read.body);
    assert_eq!(app.chain.currentness_hits(), hits);
    assert_eq!(
        read.headers
            .get("x-person-backup-collection-state")
            .unwrap(),
        "historical"
    );
    app.chain.set_mode(ChainMode::Unavailable);
    let offline_read = app.get_catalog(None).await;
    assert_eq!(
        offline_read.status,
        StatusCode::OK,
        "{:?}",
        offline_read.body
    );
    let probe = app.probe_authorization(BackupCapability::Reader);
    let binding = app
        .send(app.sign_request(&probe, "GET", &app.binding_target(), None))
        .await;
    assert_eq!(binding.status, StatusCode::OK);
    assert_eq!(binding.body["collection_state"], "historical");

    // Even if chain-owner becomes current again, historical is monotonic and writes skip chain reads.
    app.chain.set_mode(ChainMode::Current);
    let hits = app.chain.currentness_hits();
    let rejected = app.put_catalog(&app.initial_catalog, "", "PUT").await;
    assert_eq!(rejected.status, StatusCode::GONE);
    assert_eq!(rejected.body["error"], "collection_archived");
    assert_eq!(app.chain.currentness_hits(), hits);
}

#[tokio::test]
async fn binding_creation_terminal_and_pending_codes() {
    let cases = [
        (ChainMode::HiaRevoked, StatusCode::GONE, "host_historical"),
        (ChainMode::HiaExpired, StatusCode::GONE, "host_historical"),
        (ChainMode::HostRetired, StatusCode::GONE, "host_historical"),
        (
            ChainMode::PersonTombstoned,
            StatusCode::GONE,
            "host_historical",
        ),
        (
            ChainMode::Reserved,
            StatusCode::CONFLICT,
            "host_not_current",
        ),
        (ChainMode::Pending, StatusCode::CONFLICT, "host_not_current"),
        (
            ChainMode::PersonTombstonedLifecycleUnavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            "chain_owner_unavailable",
        ),
        (
            ChainMode::PersonTombstonedLifecycleActive,
            StatusCode::SERVICE_UNAVAILABLE,
            "chain_owner_unavailable",
        ),
    ];
    for (mode, status, code) in cases {
        let app = TestApp::new().await;
        app.chain.set_mode(mode);
        let response = app.bind().await;
        assert_eq!(
            response.status, status,
            "mode {mode:?}: {:?}",
            response.body
        );
        assert_eq!(response.body["error"], code, "mode {mode:?}");
    }
}

#[tokio::test]
async fn first_binding_generation_mismatch_is_binding_specific() {
    let app = TestApp::new().await;
    let mut mismatched = app.binding.clone();
    mismatched.nonce = fresh_nonce();
    mismatched.issued_at = now_unix();
    mismatched.pcs_state_digest = Some(format!("blake2b:{}", "77".repeat(32)));
    mismatched.person_authority_signature = None;
    mismatched.host_key_signature = None;
    let mismatched = mismatched
        .sign_person_authority(&A_SEED)
        .unwrap()
        .sign_host_key(&HOST_SEED)
        .unwrap();
    let response = app
        .send(
            Request::builder()
                .method("POST")
                .uri(app.binding_target())
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&mismatched).unwrap()))
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{:?}", response.body);
    assert_eq!(response.body["error"], "pcs_state_digest_mismatch");
    let state = app.bind().await;
    assert_eq!(state.status, StatusCode::CREATED, "{:?}", state.body);
}

#[tokio::test]
async fn identity_manifest_person_signature_and_manifest_retrieval() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    let payload = identity_payload(&app).await;
    let snapshot = app
        .initial_catalog
        .seal_identity_payload_v2(&app.material, &payload)
        .unwrap();
    let value = serde_json::to_value(&snapshot).unwrap();
    let target = format!(
        "/person-backups/{}/identity/{}/1",
        app.binding.backup_set_id, snapshot.host_id
    );
    let object_ref =
        did_sdk::backup_v2::identity_snapshot_ref(&app.binding.backup_set_id, &snapshot.host_id, 1);
    let missing_person = app.request_authorization(
        BackupHttpMethod::Put,
        &target,
        Some(BackupPayloadClass::IdentityPayloadV2),
        Some(&object_ref),
        Some(&value),
        BackupCapability::Writer,
        true,
        false,
    );
    let response = app
        .send(app.sign_request(&missing_person, "PUT", &target, Some(&value)))
        .await;
    assert_eq!(
        response.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "invalid_authorization");

    let valid = app.request_authorization(
        BackupHttpMethod::Put,
        &target,
        Some(BackupPayloadClass::IdentityPayloadV2),
        Some(&object_ref),
        Some(&value),
        BackupCapability::Writer,
        true,
        true,
    );
    let response = app
        .send(app.sign_request(&valid, "PUT", &target, Some(&value)))
        .await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
    let digest = response
        .headers
        .get("x-person-backup-authorization-digest")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(digest.starts_with("blake2b:"));

    let manifest_target = format!(
        "/person-backups/{}/authorization/{}",
        app.binding.backup_set_id,
        digest.strip_prefix("blake2b:").unwrap()
    );
    let read = app.read_authorization(&manifest_target, BackupCapability::Reader);
    let response = app
        .send(app.sign_request(&read, "GET", &manifest_target, None))
        .await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);
    assert_eq!(response.body, serde_json::to_value(&valid).unwrap());
}

#[tokio::test]
async fn http_legacy_refusals_and_config_roots_failure() {
    let app = TestApp::new().await;
    assert_eq!(app.bind().await.status, StatusCode::CREATED);
    let target = format!("/person-backups/{}/catalog", app.binding.backup_set_id);
    let value = serde_json::to_value(&app.initial_catalog).unwrap();
    let object_ref = catalog_object_ref(&app.binding.backup_set_id, 1);
    let auth = app.request_authorization(
        BackupHttpMethod::Put,
        &target,
        Some(BackupPayloadClass::Catalog),
        Some(&object_ref),
        Some(&value),
        BackupCapability::Writer,
        true,
        false,
    );

    let response = app
        .send(
            Request::builder()
                .method("PUT")
                .uri(&target)
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&value).unwrap()))
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);

    let response = app
        .send(
            Request::builder()
                .method("PUT")
                .uri(&target)
                .header("x-person-backup-authorization", "AAAA")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);
    assert_eq!(response.headers.get("cache-control").unwrap(), "no-store");

    let response = app
        .send(
            Request::builder()
                .method("PUT")
                .uri(&target)
                .header("x-person-backup-authorization", "A".repeat(16_385))
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(response.body["error"], "authorization_too_large");

    let response = app
        .send(
            Request::builder()
                .method("PUT")
                .uri(&target)
                .header("x-person-backup-authorization", auth_header(&auth))
                .body(Body::from(serde_json::to_vec(&value).unwrap()))
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);

    let response = app
        .send(
            Request::builder()
                .method("POST")
                .uri(app.binding_target())
                .header("x-person-backup-host-operation", "legacy")
                .header("content-type", "application/json")
                .body(Body::from(app.binding_body()))
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::GONE);
    assert_eq!(response.body["error"], "legacy_host_operation_retired");

    let response = app
        .send(
            Request::builder()
                .method("POST")
                .uri(app.binding_target())
                .header("x-person-backup-signer", "did:key:legacy")
                .header("content-type", "application/json")
                .body(Body::from(app.binding_body()))
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::GONE);
    assert_eq!(
        response.body["error"],
        "legacy_backup_authorization_retired"
    );

    let response = app
        .send(
            Request::builder()
                .method("GET")
                .uri("/person-backups/legacy")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::NOT_FOUND);
    assert_eq!(response.headers.get("cache-control").unwrap(), "no-store");

    let response = app
        .send(
            Request::builder()
                .method("DELETE")
                .uri(app.binding_target())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(response.body["error"], "method_not_allowed");

    let bad_query = format!("{target}?unknown=1");
    let auth = app.read_authorization(&bad_query, BackupCapability::Reader);
    let response = app
        .send(app.sign_request(&auth, "GET", &bad_query, None))
        .await;
    assert_eq!(response.status, StatusCode::BAD_REQUEST);

    let response = app
        .send(
            Request::builder()
                .method("GET")
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.headers.get("cache-control").unwrap(), "no-store");

    let temp = tempfile::tempdir().unwrap();
    let config = person_backup_service::PersonBackupConfig::from_toml(&format!(
        "[service]\nenabled = false\nlisten = \"127.0.0.1:0\"\n[storage]\npath = \"{}\"\n",
        temp.path().join("no-roots.sqlite").display()
    ))
    .unwrap();
    let no_chain_app = person_backup_service::build_router_from_config(config).unwrap();
    let response = no_chain_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(app.binding_target())
                .header("content-type", "application/json")
                .body(Body::from(app.binding_body()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["error"], "chain_owner_attestation_roots_unavailable");
}

#[tokio::test]
async fn state_version_and_audit_fence_and_restart_persistence() {
    let app = TestApp::new().await;
    assert_eq!(app.bind().await.status, StatusCode::CREATED);
    let target = format!("/person-backups/{}/catalog", app.binding.backup_set_id);
    let value = serde_json::to_value(&app.initial_catalog).unwrap();
    let object_ref = catalog_object_ref(&app.binding.backup_set_id, 1);
    let auth = app.request_authorization(
        BackupHttpMethod::Put,
        &target,
        Some(BackupPayloadClass::Catalog),
        Some(&object_ref),
        Some(&value),
        BackupCapability::Writer,
        true,
        false,
    );
    let response = app
        .send(app.sign_request(&auth, "PUT", &target, Some(&value)))
        .await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);

    app.chain.set_state_version(39, 38);
    let lower = app.put_catalog(&app.initial_catalog, "", "PUT").await;
    assert_eq!(lower.status, StatusCode::CONFLICT, "{:?}", lower.body);
    assert_eq!(lower.body["error"], "state_version_regression");

    app.chain.set_state_version(40, 99);
    let audit = app.put_catalog(&app.initial_catalog, "", "PUT").await;
    assert_eq!(audit.status, StatusCode::BAD_GATEWAY, "{:?}", audit.body);
    assert_eq!(audit.body["error"], "chain_owner_verification_failed");

    app.chain.set_state_version(40, 41);
    app.chain.set_head(
        Some(&app.binding.backup_set_id),
        1,
        &app.initial_catalog.catalog_digest().unwrap(),
    );
    let response = app
        .send(app.sign_request(&auth, "PUT", &target, Some(&value)))
        .await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);
    assert_eq!(
        response.headers.get("x-person-backup-replay").unwrap(),
        "true"
    );

    // Restart the router over the same SQLite file: the accepted replay nonce and result survive.
    let restarted = person_backup_service::build_router_from_config(app.config.clone()).unwrap();
    let response = restarted
        .clone()
        .oneshot(app.sign_request(&auth, "PUT", &target, Some(&value)))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["catalog_revision"], 1);

    let restart_app = AppProxy {
        router: restarted,
        app: &app,
    };
    let read = restart_app.get_catalog(Some(1)).await;
    assert_eq!(read.status, StatusCode::OK, "{:?}", read.body);
}

struct AppProxy<'a> {
    router: axum::Router,
    app: &'a TestApp,
}

impl AppProxy<'_> {
    async fn get_catalog(&self, revision: Option<u64>) -> common::TestResponse {
        let target = format!(
            "/person-backups/{}/catalog/{}",
            self.app.binding.backup_set_id,
            revision.unwrap_or(1)
        );
        let auth = self
            .app
            .read_authorization(&target, BackupCapability::Reader);
        let response = self
            .router
            .clone()
            .oneshot(self.app.sign_request(&auth, "GET", &target, None))
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        common::TestResponse {
            status,
            headers,
            body: serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        }
    }
}

#[tokio::test]
async fn concurrent_first_binders_produce_one_binding() {
    let app = TestApp::new().await;
    let (first, second) = tokio::join!(
        app.send(
            Request::builder()
                .method("POST")
                .uri(app.binding_target())
                .header("content-type", "application/json")
                .body(Body::from(app.binding_body()))
                .unwrap()
        ),
        app.send(
            Request::builder()
                .method("POST")
                .uri(app.binding_target())
                .header("content-type", "application/json")
                .body(Body::from(app.binding_body()))
                .unwrap()
        )
    );
    let mut statuses = [first.status.as_u16(), second.status.as_u16()];
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 201]);
}

#[tokio::test]
async fn final_currentness_read_retires_without_storing_identity_or_nonce() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    let payload = identity_payload(&app).await;
    let snapshot = app
        .initial_catalog
        .seal_identity_payload_v2(&app.material, &payload)
        .unwrap();
    let hits = app.chain.currentness_hits();
    app.chain
        .set_mode_after_currentness_hits(hits + 2, ChainMode::HostRetired);
    let identity_before: i64 = {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM backup_identity_snapshots",
            [],
            |row| row.get(0),
        )
        .unwrap()
    };
    let writes_before: i64 = {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM backup_write_authorizations",
            [],
            |row| row.get(0),
        )
        .unwrap()
    };
    let response = app.put_identity(&snapshot).await;
    assert_eq!(response.status, StatusCode::GONE, "{:?}", response.body);
    assert_eq!(response.body["error"], "collection_archived");
    let (identity_after, writes_after, state): (i64, i64, String) = {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        let identity = conn
            .query_row(
                "SELECT COUNT(*) FROM backup_identity_snapshots",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let writes = conn
            .query_row(
                "SELECT COUNT(*) FROM backup_write_authorizations",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let state = conn
            .query_row(
                "SELECT collection_state FROM backup_collections",
                [],
                |row| row.get(0),
            )
            .unwrap();
        (identity, writes, state)
    };
    assert_eq!(identity_before, identity_after);
    assert_eq!(writes_before, writes_after);
    assert_eq!(state, "historical");

    app.chain.set_mode(ChainMode::Current);
    let hits = app.chain.currentness_hits();
    let probe = app.probe_authorization(BackupCapability::Reader);
    let binding = app
        .send(app.sign_request(&probe, "GET", &app.binding_target(), None))
        .await;
    assert_eq!(binding.body["collection_state"], "historical");
    assert_eq!(app.chain.currentness_hits(), hits);
}

#[tokio::test]
async fn person_tombstone_is_terminal_for_existing_collections() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    app.chain.set_mode(ChainMode::PersonTombstoned);
    let response = app.put_catalog(&app.initial_catalog, "", "PUT").await;
    assert_eq!(response.status, StatusCode::GONE, "{:?}", response.body);
    assert_eq!(response.body["error"], "collection_archived");
    let read = app.get_catalog(Some(1)).await;
    assert_eq!(read.status, StatusCode::OK, "{:?}", read.body);
    assert_eq!(
        read.headers
            .get("x-person-backup-collection-state")
            .unwrap(),
        "historical"
    );
}

#[tokio::test]
async fn private_orphan_replacement_supersedes_old_authorization_and_catalog_pins() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    let first = app
        .initial_catalog
        .seal_private_block(
            &app.material,
            "2027-01-02",
            "UTC",
            1,
            CATALOG_CREATED_AT,
            json!({"opaque": 1}),
        )
        .unwrap();
    let second = app
        .initial_catalog
        .seal_private_block(
            &app.material,
            "2027-01-02",
            "UTC",
            1,
            CATALOG_CREATED_AT,
            json!({"opaque": 2}),
        )
        .unwrap();
    let target = format!(
        "/person-backups/{}/private/2027-01-02/1",
        app.binding.backup_set_id
    );
    let object_ref =
        did_sdk::backup_v2::private_data_block_ref(&app.binding.backup_set_id, "2027-01-02", 1);
    let value1 = serde_json::to_value(&first).unwrap();
    let auth1 = app.request_authorization(
        BackupHttpMethod::Put,
        &target,
        Some(BackupPayloadClass::PrivateBlock),
        Some(&object_ref),
        Some(&value1),
        BackupCapability::Writer,
        true,
        false,
    );
    let response = app
        .send(app.sign_request(&auth1, "PUT", &target, Some(&value1)))
        .await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);

    let value2 = serde_json::to_value(&second).unwrap();
    let auth2 = app.request_authorization(
        BackupHttpMethod::Put,
        &target,
        Some(BackupPayloadClass::PrivateBlock),
        Some(&object_ref),
        Some(&value2),
        BackupCapability::Writer,
        true,
        false,
    );
    let response = app
        .send(app.sign_request(&auth2, "PUT", &target, Some(&value2)))
        .await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);

    let old_replay = app
        .send(app.sign_request(&auth1, "PUT", &target, Some(&value1)))
        .await;
    assert_eq!(
        old_replay.status,
        StatusCode::CONFLICT,
        "{:?}",
        old_replay.body
    );
    assert_eq!(old_replay.body["error"], "object_conflict");

    let catalog2 = sign_catalog(
        &app,
        &app.initial_catalog.append_private_block(&second).unwrap(),
    )
    .await;
    let response = app.publish_catalog(&catalog2).await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
    let read = app.get_private("2027-01-02", 1).await;
    assert_eq!(read.status, StatusCode::OK, "{:?}", read.body);
    assert_eq!(read.body, value2);
    let expected_digest = auth2.authorization_digest().unwrap();
    assert_eq!(
        read.headers
            .get("x-person-backup-authorization-digest")
            .unwrap()
            .to_str()
            .unwrap(),
        expected_digest
    );
}

#[tokio::test]
async fn person_and_recovery_roles_cannot_be_used_as_collection_capabilities() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    let target = format!("/person-backups/{}/catalog", app.binding.backup_set_id);
    let reader = app.read_authorization(&target, BackupCapability::Reader);
    let input = reader.signing_input().unwrap();
    let mut person_signed = reader.clone();
    person_signed.capability_signature = Some(hex::encode(
        did_sdk::crypto::ed25519::sign_with_seed(&A_SEED, &input),
    ));
    let response = app
        .send(app.sign_request(&person_signed, "GET", &target, None))
        .await;
    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "invalid_authorization_signature");

    let mut r_signed = reader;
    r_signed.capability_signature = Some(hex::encode(did_sdk::crypto::ed25519::sign_with_seed(
        &R_SEED, &input,
    )));
    let response = app
        .send(app.sign_request(&r_signed, "GET", &target, None))
        .await;
    assert_eq!(
        response.status,
        StatusCode::UNAUTHORIZED,
        "{:?}",
        response.body
    );

    let writer = app.read_authorization(&target, BackupCapability::Writer);
    let response = app
        .send(app.sign_request(&writer, "GET", &target, None))
        .await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);

    let value = serde_json::to_value(&app.initial_catalog).unwrap();
    let object_ref = catalog_object_ref(&app.binding.backup_set_id, 1);
    let write = app.request_authorization(
        BackupHttpMethod::Put,
        &target,
        Some(BackupPayloadClass::Catalog),
        Some(&object_ref),
        Some(&value),
        BackupCapability::Writer,
        true,
        false,
    );
    let mut reader_write = serde_json::to_value(&write).unwrap();
    reader_write["capability"] = json!("reader");
    let response = app
        .send(
            Request::builder()
                .method("PUT")
                .uri(&target)
                .header("content-type", "application/json")
                .header(
                    "x-person-backup-authorization",
                    base64url_encode(&serde_json::to_vec(&reader_write).unwrap()),
                )
                .body(Body::from(serde_json::to_vec(&value).unwrap()))
                .unwrap(),
        )
        .await;
    assert_eq!(
        response.status,
        StatusCode::FORBIDDEN,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "capability_not_allowed");
}

#[tokio::test]
async fn duplicate_headers_and_legacy_plus_new_are_rejected() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    let target = format!("/person-backups/{}/catalog", app.binding.backup_set_id);
    let reader = app.read_authorization(&target, BackupCapability::Reader);
    let header = auth_header(&reader);
    let response = app
        .send(
            Request::builder()
                .method("GET")
                .uri(&target)
                .header("x-person-backup-authorization", &header)
                .header("x-person-backup-authorization", &header)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "invalid_argument");

    let response = app
        .send(
            Request::builder()
                .method("GET")
                .uri(&target)
                .header("x-person-backup-authorization", &header)
                .header("x-person-backup-host-operation", "legacy")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(response.status, StatusCode::GONE, "{:?}", response.body);
    assert_eq!(response.body["error"], "legacy_host_operation_retired");
}

#[tokio::test]
async fn unavailable_currentness_does_not_consume_nonce_or_store_and_can_retry() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    let payload = identity_payload(&app).await;
    let snapshot = app
        .initial_catalog
        .seal_identity_payload_v2(&app.material, &payload)
        .unwrap();
    let value = serde_json::to_value(&snapshot).unwrap();
    let target = format!(
        "/person-backups/{}/identity/{}/1",
        app.binding.backup_set_id, snapshot.host_id
    );
    let object_ref =
        did_sdk::backup_v2::identity_snapshot_ref(&app.binding.backup_set_id, &snapshot.host_id, 1);
    let authorization = app.request_authorization(
        BackupHttpMethod::Put,
        &target,
        Some(BackupPayloadClass::IdentityPayloadV2),
        Some(&object_ref),
        Some(&value),
        BackupCapability::Writer,
        true,
        true,
    );
    app.chain.set_mode(ChainMode::Unavailable);
    let response = app
        .send(app.sign_request(&authorization, "PUT", &target, Some(&value)))
        .await;
    assert_eq!(
        response.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "chain_owner_unavailable");
    let identity_count: i64 = {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM backup_identity_snapshots",
            [],
            |row| row.get(0),
        )
        .unwrap()
    };
    assert_eq!(identity_count, 0);
    app.chain.set_mode(ChainMode::Current);
    let response = app
        .send(app.sign_request(&authorization, "PUT", &target, Some(&value)))
        .await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
}

#[tokio::test]
async fn legacy_and_unknown_payload_classes_are_refused_without_signature_oracle() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    let payload = identity_payload(&app).await;
    let snapshot = app
        .initial_catalog
        .seal_identity_payload_v2(&app.material, &payload)
        .unwrap();
    let value = serde_json::to_value(&snapshot).unwrap();
    let target = format!(
        "/person-backups/{}/identity/{}/1",
        app.binding.backup_set_id, snapshot.host_id
    );
    let object_ref =
        did_sdk::backup_v2::identity_snapshot_ref(&app.binding.backup_set_id, &snapshot.host_id, 1);
    let valid = app.request_authorization(
        BackupHttpMethod::Put,
        &target,
        Some(BackupPayloadClass::IdentityPayloadV2),
        Some(&object_ref),
        Some(&value),
        BackupCapability::Writer,
        true,
        true,
    );
    for legacy in [
        "aimail.person-backup.identity-snapshot",
        "aimail.person-backup.store-snapshot",
        "aimail.person-backup.object",
    ] {
        let mut changed = serde_json::to_value(&valid).unwrap();
        changed["payload_class"] = json!(legacy);
        let response = app
            .send(
                Request::builder()
                    .method("PUT")
                    .uri(&target)
                    .header("content-type", "application/json")
                    .header(
                        "x-person-backup-authorization",
                        base64url_encode(&serde_json::to_vec(&changed).unwrap()),
                    )
                    .body(Body::from(serde_json::to_vec(&value).unwrap()))
                    .unwrap(),
            )
            .await;
        assert_eq!(
            response.status,
            StatusCode::UNPROCESSABLE_ENTITY,
            "{legacy}: {:?}",
            response.body
        );
        assert_eq!(response.body["error"], "unsupported_payload_class");
    }
}

#[tokio::test]
async fn transaction_failure_before_catalog_or_nonce_insert_rolls_back_and_retries() {
    let app = TestApp::new().await;
    assert_eq!(app.bind().await.status, StatusCode::CREATED);
    let target = format!("/person-backups/{}/catalog", app.binding.backup_set_id);
    let value = serde_json::to_value(&app.initial_catalog).unwrap();
    let object_ref = catalog_object_ref(&app.binding.backup_set_id, 1);
    let authorization = app.request_authorization(
        BackupHttpMethod::Put,
        &target,
        Some(BackupPayloadClass::Catalog),
        Some(&object_ref),
        Some(&value),
        BackupCapability::Writer,
        true,
        false,
    );
    {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_catalog BEFORE INSERT ON backup_catalogs \
             BEGIN SELECT RAISE(ABORT, 'injected catalog failure'); END;",
        )
        .unwrap();
    }
    let response = app
        .send(app.sign_request(&authorization, "PUT", &target, Some(&value)))
        .await;
    assert_eq!(
        response.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "storage_error");
    let counts = |path: &str| -> (i64, i64, i64) {
        let conn = rusqlite::Connection::open(path).unwrap();
        let catalogs = conn
            .query_row("SELECT COUNT(*) FROM backup_catalogs", [], |row| row.get(0))
            .unwrap();
        let writes = conn
            .query_row(
                "SELECT COUNT(*) FROM backup_write_authorizations",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let nonces = conn
            .query_row(
                "SELECT COUNT(*) FROM backup_authorization_nonces",
                [],
                |row| row.get(0),
            )
            .unwrap();
        (catalogs, writes, nonces)
    };
    assert_eq!(counts(&app.config.storage.path), (0, 0, 1));
    {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.execute_batch(
            "DROP TRIGGER fail_catalog; \
             CREATE TRIGGER fail_nonce BEFORE INSERT ON backup_authorization_nonces \
             WHEN NEW.operation = 'request' \
             BEGIN SELECT RAISE(ABORT, 'injected nonce failure'); END;",
        )
        .unwrap();
    }
    let response = app
        .send(app.sign_request(&authorization, "PUT", &target, Some(&value)))
        .await;
    assert_eq!(
        response.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{:?}",
        response.body
    );
    assert_eq!(counts(&app.config.storage.path), (0, 0, 1));
    {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.execute_batch("DROP TRIGGER fail_nonce;").unwrap();
    }
    let response = app
        .send(app.sign_request(&authorization, "PUT", &target, Some(&value)))
        .await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
    assert_eq!(counts(&app.config.storage.path), (1, 1, 2));
}

async fn post_extra_binding(app: &TestApp, binding: &BackupAuthorization) -> common::TestResponse {
    let target = format!("/person-backups/{}/binding", binding.backup_set_id);
    app.send(
        Request::builder()
            .method("POST")
            .uri(target)
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(binding).unwrap()))
            .unwrap(),
    )
    .await
}

fn collection_states(path: &str) -> Vec<(String, String)> {
    let conn = rusqlite::Connection::open(path).unwrap();
    let mut statement = conn
        .prepare(
            "SELECT backup_set_id, collection_state FROM backup_collections ORDER BY backup_set_id",
        )
        .unwrap();
    let rows = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap();
    rows.map(|row| row.unwrap()).collect()
}

#[tokio::test]
async fn raw_410_without_signed_lifecycle_is_retryable_and_never_historical() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    for mode in [
        ChainMode::PersonTombstonedLifecycleUnavailable,
        ChainMode::PersonTombstonedLifecycleActive,
    ] {
        app.chain.set_mode(mode);
        let response = app.put_catalog(&app.initial_catalog, "", "PUT").await;
        assert_eq!(
            response.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "mode {mode:?}: {:?}",
            response.body
        );
        assert_eq!(response.body["error"], "chain_owner_unavailable");
        assert!(
            collection_states(&app.config.storage.path)
                .iter()
                .all(|(_, state)| state != "historical")
        );
    }
    // The same raw 410 becomes actionable only after a fresh signed lifecycle proves retirement.
    app.chain.set_mode(ChainMode::PersonTombstoned);
    let response = app.put_catalog(&app.initial_catalog, "", "PUT").await;
    assert_eq!(response.status, StatusCode::GONE, "{:?}", response.body);
    assert_eq!(response.body["error"], "collection_archived");
    assert!(
        collection_states(&app.config.storage.path)
            .iter()
            .all(|(_, state)| state == "historical")
    );
}

#[tokio::test]
async fn signed_revoked_and_expired_bundles_terminal_without_lifecycle_endpoint() {
    for mode in [
        ChainMode::HiaRevokedLifecycleUnavailable,
        ChainMode::HiaRevokedLifecycleInconsistent,
        ChainMode::HiaExpired,
    ] {
        let app = TestApp::new().await;
        bind_and_first_catalog(&app).await;
        app.chain.set_mode(mode);
        let lifecycle_before = app.chain.lifecycle_hits();
        let response = app.put_catalog(&app.initial_catalog, "", "PUT").await;
        assert_eq!(
            response.status,
            StatusCode::GONE,
            "mode {mode:?}: {:?}",
            response.body
        );
        assert_eq!(response.body["error"], "collection_archived");
        assert_eq!(
            app.chain.lifecycle_hits(),
            lifecycle_before,
            "mode {mode:?} must use the already-fetched signed bundle"
        );
    }
}

#[tokio::test]
async fn reserved_signed_lifecycle_is_pending_for_first_binding_and_terminal_for_existing() {
    let app = TestApp::new().await;
    app.chain.set_mode(ChainMode::Reserved);
    let response = app.bind().await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{:?}", response.body);
    assert_eq!(response.body["error"], "host_not_current");
    assert!(collection_states(&app.config.storage.path).is_empty());

    app.chain.set_mode(ChainMode::Current);
    let response = app.bind().await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);

    app.chain.set_mode(ChainMode::Reserved);
    let response = app.put_catalog(&app.initial_catalog, "", "PUT").await;
    assert_eq!(response.status, StatusCode::GONE, "{:?}", response.body);
    assert_eq!(response.body["error"], "collection_archived");
    assert_eq!(
        collection_states(&app.config.storage.path)[0].1,
        "historical"
    );
}

#[tokio::test]
async fn host_terminal_observation_marks_all_collections_for_host() {
    let app = TestApp::new().await;
    assert_eq!(app.bind().await.status, StatusCode::CREATED);
    let extra = app.extra_binding();
    let response = post_extra_binding(&app, &extra).await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
    assert_eq!(collection_states(&app.config.storage.path).len(), 2);

    app.chain.set_mode(ChainMode::HostRetired);
    let hits = app.chain.currentness_hits();
    let response = app.put_catalog(&app.initial_catalog, "", "PUT").await;
    assert_eq!(response.status, StatusCode::GONE, "{:?}", response.body);
    assert_eq!(response.body["error"], "collection_archived");
    assert_eq!(app.chain.currentness_hits(), hits + 1);
    let states = collection_states(&app.config.storage.path);
    assert_eq!(states.len(), 2);
    assert!(states.iter().all(|(_, state)| state == "historical"));
}

#[tokio::test]
async fn host_only_sweep_retires_all_collections_without_reading_pcs() {
    let app = TestApp::new().await;
    assert_eq!(app.bind().await.status, StatusCode::CREATED);
    let extra = app.extra_binding();
    assert_eq!(
        post_extra_binding(&app, &extra).await.status,
        StatusCode::CREATED
    );
    app.chain.set_mode(ChainMode::HostRetired);
    let hits = app.chain.currentness_hits();
    let marked = person_backup_service::classify_stored_hosts_once(app.config.clone())
        .await
        .unwrap();
    assert_eq!(marked, 2);
    assert_eq!(app.chain.currentness_hits(), hits);
    let states = collection_states(&app.config.storage.path);
    assert_eq!(states.len(), 2);
    assert!(states.iter().all(|(_, state)| state == "historical"));
}

#[tokio::test]
async fn binding_replay_uses_two_fresh_reads_and_advances_fence() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    app.chain.set_state_version(42, 43);
    let hits = app.chain.currentness_hits();
    let nonces_before = app.chain.currentness_nonces.lock().unwrap().clone();
    let response = app.bind().await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);
    assert_eq!(response.body["collection_state"], "current");
    assert_eq!(response.body["last_verified_state_version"], 42);
    assert_eq!(response.body["last_verified_audit_id"], 43);
    assert_eq!(app.chain.currentness_hits(), hits + 2);
    let nonces_after = app.chain.currentness_nonces.lock().unwrap().clone();
    assert_eq!(nonces_after.len(), nonces_before.len() + 2);
    let fresh: std::collections::BTreeSet<_> = nonces_after.iter().collect();
    assert_eq!(fresh.len(), nonces_after.len());
    let state: (String, i64, i64) = {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.query_row(
            "SELECT collection_state, last_verified_state_version, last_verified_audit_id \
             FROM backup_collections",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .unwrap()
    };
    assert_eq!(state, ("current".to_string(), 42, 43));
}

#[tokio::test]
async fn first_binding_final_read_retirement_is_not_stored_and_retries() {
    let app = TestApp::new().await;
    app.chain
        .set_mode_after_currentness_hits(2, ChainMode::HostRetired);
    let response = app.bind().await;
    assert_eq!(response.status, StatusCode::GONE, "{:?}", response.body);
    assert_eq!(response.body["error"], "host_historical");
    assert_eq!(app.chain.currentness_hits(), 2);
    assert!(collection_states(&app.config.storage.path).is_empty());
    app.chain.set_mode(ChainMode::Current);
    let response = app.bind().await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
}

#[tokio::test]
async fn published_identity_accepts_fresh_authorization_without_object_mutation() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    let payload = identity_payload(&app).await;
    let snapshot = app
        .initial_catalog
        .seal_identity_payload_v2(&app.material, &payload)
        .unwrap();
    let first = app.put_identity(&snapshot).await;
    assert_eq!(first.status, StatusCode::CREATED, "{:?}", first.body);
    let original_digest = first
        .headers
        .get("x-person-backup-authorization-digest")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let catalog2 = sign_catalog(
        &app,
        &app.initial_catalog
            .append_identity_snapshot(&snapshot)
            .unwrap(),
    )
    .await;
    let publish = app.publish_catalog(&catalog2).await;
    assert_eq!(publish.status, StatusCode::CREATED, "{:?}", publish.body);
    app.chain.set_head(
        Some(&app.binding.backup_set_id),
        2,
        &catalog2.catalog_digest().unwrap(),
    );
    let writes_before: i64 = {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM backup_write_authorizations",
            [],
            |row| row.get(0),
        )
        .unwrap()
    };
    let hits = app.chain.currentness_hits();
    let response = app.put_identity(&snapshot).await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);
    assert_eq!(app.chain.currentness_hits(), hits + 2);
    let new_digest = response
        .headers
        .get("x-person-backup-authorization-digest")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_ne!(new_digest, original_digest);
    let (count, primary, writes_after): (i64, String, i64) = {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        let count = conn
            .query_row(
                "SELECT COUNT(*) FROM backup_identity_snapshots",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let primary = conn
            .query_row(
                "SELECT primary_write_authorization_digest FROM backup_identity_snapshots",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let writes = conn
            .query_row(
                "SELECT COUNT(*) FROM backup_write_authorizations",
                [],
                |row| row.get(0),
            )
            .unwrap();
        (count, primary, writes)
    };
    assert_eq!(count, 1);
    assert_eq!(primary, original_digest);
    assert_eq!(writes_after, writes_before + 1);
}

#[tokio::test]
async fn published_private_block_accepts_fresh_authorization_without_mutation() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    let block = app
        .initial_catalog
        .seal_private_block(
            &app.material,
            "2027-01-02",
            "UTC",
            1,
            CATALOG_CREATED_AT,
            json!({"opaque": 1}),
        )
        .unwrap();
    let first = app.put_private(&block).await;
    assert_eq!(first.status, StatusCode::CREATED, "{:?}", first.body);
    let original_digest = first
        .headers
        .get("x-person-backup-authorization-digest")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    let catalog2 = sign_catalog(
        &app,
        &app.initial_catalog.append_private_block(&block).unwrap(),
    )
    .await;
    let publish = app.publish_catalog(&catalog2).await;
    assert_eq!(publish.status, StatusCode::CREATED, "{:?}", publish.body);
    app.chain.set_head(
        Some(&app.binding.backup_set_id),
        2,
        &catalog2.catalog_digest().unwrap(),
    );
    let response = app.put_private(&block).await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);
    let primary: String = {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.query_row(
            "SELECT primary_write_authorization_digest FROM backup_private_blocks",
            [],
            |row| row.get(0),
        )
        .unwrap()
    };
    assert_eq!(primary, original_digest);
}

#[tokio::test]
async fn quota_counts_only_catalog_and_object_json_at_exact_limit() {
    let mut app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    let payload = identity_payload(&app).await;
    let snapshot = app
        .initial_catalog
        .seal_identity_payload_v2(&app.material, &payload)
        .unwrap();
    let catalog_len = serde_json::to_string(&app.initial_catalog).unwrap().len() as u64;
    let identity_len = serde_json::to_string(&snapshot).unwrap().len() as u64;
    app.rebuild_with_total_limit(catalog_len + identity_len);

    let response = app.put_identity(&snapshot).await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
    // A fresh authorization for the exact same object adds only uncounted audit metadata.
    let response = app.put_identity(&snapshot).await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);
    // An idempotent catalog authorization at the same exact limit must not double-count.
    let response = app.put_catalog(&app.initial_catalog, "", "PUT").await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);

    let catalog2 = sign_catalog(
        &app,
        &app.initial_catalog
            .append_identity_snapshot(&snapshot)
            .unwrap(),
    )
    .await;
    let response = app.publish_catalog(&catalog2).await;
    assert_eq!(response.status, StatusCode::CONFLICT, "{:?}", response.body);
    assert_eq!(response.body["error"], "collection_storage_quota_exceeded");
    let read = app.get_catalog(Some(1)).await;
    assert_eq!(read.status, StatusCode::OK, "{:?}", read.body);
    let counts: (i64, i64) = {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        let catalogs = conn
            .query_row("SELECT COUNT(*) FROM backup_catalogs", [], |row| row.get(0))
            .unwrap();
        let identity = conn
            .query_row(
                "SELECT COUNT(*) FROM backup_identity_snapshots",
                [],
                |row| row.get(0),
            )
            .unwrap();
        (catalogs, identity)
    };
    assert_eq!(counts, (1, 1));

    let catalog2_len = serde_json::to_string(&catalog2).unwrap().len() as u64;
    app.rebuild_with_total_limit(catalog_len + identity_len + catalog2_len);
    let response = app.publish_catalog(&catalog2).await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
}

#[tokio::test]
async fn valid_new_host_generation_retires_existing_collection() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    let next_generation = chain_fixture_with([0x33; 32], A_SEED, R_SEED);
    app.chain.set_bundle(next_generation.bundle);
    let response = app.put_catalog(&app.initial_catalog, "", "PUT").await;
    assert_eq!(response.status, StatusCode::GONE, "{:?}", response.body);
    assert_eq!(response.body["error"], "collection_archived");
    assert_eq!(
        collection_states(&app.config.storage.path)[0].1,
        "historical"
    );
}

#[tokio::test]
async fn identity_object_size_limit_boundary_and_no_store() {
    let mut app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    let payload = identity_payload(&app).await;
    let snapshot = app
        .initial_catalog
        .seal_identity_payload_v2(&app.material, &payload)
        .unwrap();
    let length = serde_json::to_vec(&snapshot).unwrap().len() as u64;
    app.rebuild_with_identity_object_limit(length - 1);
    let response = app.put_identity(&snapshot).await;
    assert_eq!(
        response.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "identity_snapshot_too_large");
    assert_eq!(response.headers.get("cache-control").unwrap(), "no-store");
    let count: i64 = {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM backup_identity_snapshots",
            [],
            |row| row.get(0),
        )
        .unwrap()
    };
    assert_eq!(count, 0);
    app.rebuild_with_identity_object_limit(length);
    let response = app.put_identity(&snapshot).await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
}

#[tokio::test]
async fn legacy_row_returns_gone() {
    let app = TestApp::new().await;
    {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.execute_batch("CREATE TABLE backup_v2_collections (backup_set_id TEXT PRIMARY KEY);")
            .unwrap();
        conn.execute(
            "INSERT INTO backup_v2_collections (backup_set_id) VALUES (?1)",
            rusqlite::params![app.binding.backup_set_id],
        )
        .unwrap();
    }
    let probe = app.probe_authorization(BackupCapability::Reader);
    let target = app.binding_target();
    let response = app
        .send(app.sign_request(&probe, "GET", &target, None))
        .await;
    assert_eq!(response.status, StatusCode::GONE, "{:?}", response.body);
    assert_eq!(response.body["error"], "legacy_collection_retired");
}

#[tokio::test]
async fn duplicate_unknown_and_null_binding_fields_are_rejected() {
    let app = TestApp::new().await;
    let send = |body: String| {
        let app = &app;
        async move {
            app.send(
                Request::builder()
                    .method("POST")
                    .uri(app.binding_target())
                    .header("content-type", "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
        }
    };
    let response = send("{\"profile\":\"x\",\"profile\":\"y\"}".to_string()).await;
    assert_eq!(
        response.status,
        StatusCode::BAD_REQUEST,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "invalid_argument");
    assert_eq!(response.headers.get("cache-control").unwrap(), "no-store");

    let mut unknown = serde_json::to_value(&app.binding).unwrap();
    unknown["unexpected"] = json!(true);
    let response = send(serde_json::to_string(&unknown).unwrap()).await;
    assert_eq!(
        response.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "invalid_collection_binding");

    let mut null = serde_json::to_value(&app.binding).unwrap();
    null["person_authority"] = Value::Null;
    let response = send(serde_json::to_string(&null).unwrap()).await;
    assert_eq!(
        response.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "invalid_collection_binding");
}

#[tokio::test]
async fn binding_insert_crash_rolls_back_and_retries() {
    let app = TestApp::new().await;
    {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_binding BEFORE INSERT ON backup_collections \
             BEGIN SELECT RAISE(ABORT, 'injected binding failure'); END;",
        )
        .unwrap();
    }
    let response = app.bind().await;
    assert_eq!(
        response.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "storage_error");
    let counts: (i64, i64) = {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        let bindings = conn
            .query_row("SELECT COUNT(*) FROM backup_collections", [], |row| {
                row.get(0)
            })
            .unwrap();
        let nonces = conn
            .query_row(
                "SELECT COUNT(*) FROM backup_authorization_nonces",
                [],
                |row| row.get(0),
            )
            .unwrap();
        (bindings, nonces)
    };
    assert_eq!(counts, (0, 0));
    {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.execute_batch("DROP TRIGGER fail_binding;").unwrap();
    }
    let response = app.bind().await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
}

#[tokio::test]
async fn identity_insert_crash_rolls_back_object_authorization_and_nonce() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    let payload = identity_payload(&app).await;
    let snapshot = app
        .initial_catalog
        .seal_identity_payload_v2(&app.material, &payload)
        .unwrap();
    let counts = || -> (i64, i64, i64) {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        let identity = conn
            .query_row(
                "SELECT COUNT(*) FROM backup_identity_snapshots",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let writes = conn
            .query_row(
                "SELECT COUNT(*) FROM backup_write_authorizations",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let nonces = conn
            .query_row(
                "SELECT COUNT(*) FROM backup_authorization_nonces",
                [],
                |row| row.get(0),
            )
            .unwrap();
        (identity, writes, nonces)
    };
    assert_eq!(counts(), (0, 1, 2));
    {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_identity BEFORE INSERT ON backup_identity_snapshots \
             BEGIN SELECT RAISE(ABORT, 'injected identity failure'); END;",
        )
        .unwrap();
    }
    let response = app.put_identity(&snapshot).await;
    assert_eq!(
        response.status,
        StatusCode::INTERNAL_SERVER_ERROR,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "storage_error");
    assert_eq!(counts(), (0, 1, 2));
    {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.execute_batch("DROP TRIGGER fail_identity;").unwrap();
    }
    let response = app.put_identity(&snapshot).await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
    assert_eq!(counts(), (1, 2, 3));
}

#[tokio::test]
async fn concurrent_different_catalog_writes_serialize_to_one_winner() {
    let app = TestApp::new().await;
    assert_eq!(app.bind().await.status, StatusCode::CREATED);
    let target = format!("/person-backups/{}/catalog", app.binding.backup_set_id);
    let value = serde_json::to_value(&app.initial_catalog).unwrap();
    let object_ref = catalog_object_ref(&app.binding.backup_set_id, 1);
    let auth1 = app.request_authorization(
        BackupHttpMethod::Put,
        &target,
        Some(BackupPayloadClass::Catalog),
        Some(&object_ref),
        Some(&value),
        BackupCapability::Writer,
        true,
        false,
    );
    let auth2 = app.request_authorization(
        BackupHttpMethod::Put,
        &target,
        Some(BackupPayloadClass::Catalog),
        Some(&object_ref),
        Some(&value),
        BackupCapability::Writer,
        true,
        false,
    );
    let req1 = app.sign_request(&auth1, "PUT", &target, Some(&value));
    let req2 = app.sign_request(&auth2, "PUT", &target, Some(&value));
    let (first, second) = tokio::join!(app.send(req1), app.send(req2));
    let statuses = [first.status, second.status];
    assert!(
        statuses.contains(&StatusCode::CREATED) && statuses.contains(&StatusCode::CONFLICT),
        "statuses {statuses:?}: {:?} / {:?}",
        first.body,
        second.body
    );
    let losing = if first.status == StatusCode::CREATED {
        &second
    } else {
        &first
    };
    assert_eq!(losing.body["error"], "collection_not_current");
    let count: i64 = {
        let conn = rusqlite::Connection::open(&app.config.storage.path).unwrap();
        conn.query_row("SELECT COUNT(*) FROM backup_catalogs", [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(count, 1);
}

#[tokio::test]
async fn per_principal_rate_limit_returns_retry_after() {
    let mut app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    app.rebuild_with_rate_limit(1);
    let first = app.get_catalog(Some(1)).await;
    assert_eq!(first.status, StatusCode::OK, "{:?}", first.body);
    let second = app.get_catalog(Some(1)).await;
    assert_eq!(
        second.status,
        StatusCode::TOO_MANY_REQUESTS,
        "{:?}",
        second.body
    );
    assert_eq!(second.body["error"], "rate_limited");
    let retry_after = second
        .headers
        .get("retry-after")
        .unwrap()
        .to_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert!(retry_after >= 1);
    assert_eq!(second.headers.get("cache-control").unwrap(), "no-store");
}

#[tokio::test]
async fn unsigned_410_at_final_read_and_exact_replay_is_retryable() {
    let app = TestApp::new().await;
    assert_eq!(app.bind().await.status, StatusCode::CREATED);
    let hits = app.chain.currentness_hits();
    app.chain
        .set_mode_after_currentness_hits(hits + 2, ChainMode::PersonTombstonedLifecycleUnavailable);
    let response = app.put_catalog(&app.initial_catalog, "", "PUT").await;
    assert_eq!(
        response.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "chain_owner_unavailable");
    assert!(
        collection_states(&app.config.storage.path)
            .iter()
            .all(|(_, state)| state != "historical")
    );

    app.chain.set_mode(ChainMode::Current);
    let digest = app.initial_catalog.catalog_digest().unwrap();
    let target = format!("/person-backups/{}/catalog", app.binding.backup_set_id);
    let value = serde_json::to_value(&app.initial_catalog).unwrap();
    let object_ref = catalog_object_ref(&app.binding.backup_set_id, 1);
    let auth = app.request_authorization(
        BackupHttpMethod::Put,
        &target,
        Some(BackupPayloadClass::Catalog),
        Some(&object_ref),
        Some(&value),
        BackupCapability::Writer,
        true,
        false,
    );
    let response = app
        .send(app.sign_request(&auth, "PUT", &target, Some(&value)))
        .await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
    assert_eq!(
        collection_states(&app.config.storage.path)[0].1,
        "provisional"
    );
    app.chain
        .set_head(Some(&app.binding.backup_set_id), 1, &digest);

    let hits = app.chain.currentness_hits();
    app.chain
        .set_mode_after_currentness_hits(hits + 2, ChainMode::PersonTombstonedLifecycleUnavailable);
    let response = app
        .send(app.sign_request(&auth, "PUT", &target, Some(&value)))
        .await;
    assert_eq!(
        response.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "chain_owner_unavailable");
    assert_eq!(
        collection_states(&app.config.storage.path)[0].1,
        "provisional"
    );
    app.chain.set_mode(ChainMode::Current);
    let response = app
        .send(app.sign_request(&auth, "PUT", &target, Some(&value)))
        .await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);
    assert_eq!(
        response.headers.get("x-person-backup-replay").unwrap(),
        "true"
    );
}

#[tokio::test]
async fn unsigned_410_on_binding_replay_does_not_archive() {
    let app = TestApp::new().await;
    bind_and_first_catalog(&app).await;
    let hits = app.chain.currentness_hits();
    app.chain
        .set_mode_after_currentness_hits(hits + 2, ChainMode::PersonTombstonedLifecycleUnavailable);
    let response = app.bind().await;
    assert_eq!(
        response.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "chain_owner_unavailable");
    assert_eq!(
        collection_states(&app.config.storage.path)[0].1,
        "provisional"
    );
    app.chain.set_mode(ChainMode::Current);
    let response = app.bind().await;
    assert_eq!(response.status, StatusCode::OK, "{:?}", response.body);
    assert_eq!(response.body["collection_state"], "current");
}

#[tokio::test]
async fn host_sweep_ignores_unsigned_lifecycle_410() {
    let app = TestApp::new().await;
    assert_eq!(app.bind().await.status, StatusCode::CREATED);
    app.chain.set_mode(ChainMode::LifecycleRaw410);
    let marked = person_backup_service::classify_stored_hosts_once(app.config.clone())
        .await
        .unwrap();
    assert_eq!(marked, 0);
    assert_eq!(
        collection_states(&app.config.storage.path)[0].1,
        "provisional"
    );
}

#[tokio::test]
async fn unsigned_410_on_first_binding_final_read_is_not_stored() {
    let app = TestApp::new().await;
    app.chain
        .set_mode_after_currentness_hits(2, ChainMode::PersonTombstonedLifecycleUnavailable);
    let response = app.bind().await;
    assert_eq!(
        response.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{:?}",
        response.body
    );
    assert_eq!(response.body["error"], "chain_owner_unavailable");
    assert_eq!(app.chain.currentness_hits(), 2);
    assert!(collection_states(&app.config.storage.path).is_empty());
    app.chain.set_mode(ChainMode::Current);
    let response = app.bind().await;
    assert_eq!(response.status, StatusCode::CREATED, "{:?}", response.body);
}
