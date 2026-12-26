//! Repeatable P0 read-path baseline for the centralized-chain service.
//!
//! This is a local benchmark harness, not a production dependency. It seeds the
//! canonical state with synthetic anchors and a matching ServiceID/HostBinding,
//! then measures the hot read endpoints entirely in-process with
//! `tower::ServiceExt::oneshot` (no HTTP client or network overhead).
//!
//! Run the baseline from the repository root:
//!
//! ```text
//! CHAIN_OWNER_CHAIN_SDK_DIR=/private/tmp/chain-sdk-main \
//!   cargo test -p centralized-chain-service --test read_path_baseline \
//!   -- --ignored --nocapture
//! ```
//!
//! Optional environment variables:
//! - `CHAIN_OWNER_BASELINE_COUNTS`: comma-separated anchor counts
//!   (default `1000,10000,100000`). Set e.g. `1000000` for a larger local run.
//! - `CHAIN_OWNER_BASELINE_ITERATIONS`: sequential samples per endpoint (default `40`).
//! - `CHAIN_OWNER_BASELINE_CONCURRENCY`: comma-separated worker counts for the
//!   concurrency sweep (default `1,16,64`).
//!
//! One `P0 ...` line is printed per measurement. The non-ignored smoke test seeds
//! a small state and checks that every measured endpoint returns 200, keeping the
//! seeding/request setup covered by normal CI without running timings there.
//!
//! Measurements are meant for same-machine before/after comparisons: record the
//! printed build/profile, anchor count, state JSON size, state hash/clone cost and
//! endpoint percentiles together.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::time::Instant;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use centralized_chain_service::{
    AppState, GenesisParticipant, HostBindingRecord, ServiceConfig, router,
};
use chain_sdk::did_sdk::host::{
    HOST_EXECUTION_PROOF_PROFILE, HOST_IDENTITY_ANCHOR_PROFILE, HOST_IDENTITY_ANCHOR_PURPOSE,
    HOST_KEY_BINDING_PROFILE, HOST_ROOT_SCHEME, HostBindingClaims, HostBindingState,
    HostExecutionProof, HostIdentityAnchor, HostIdentityAnchorClaim, HostKeyBinding, HostRef,
};
use chain_sdk::keyvault_core::crypto::encode_did_key;
use chain_sdk::{
    AnchorRecord, AnchorSubject, AnchorType, ChainRole, ServiceIdentity, ServiceIdentityState,
    ServiceKind,
};
use tower::ServiceExt as _;

const SERVICE_ID: &str = "did:web:bench-service.example";
const BENCH_HOST_KEY_SEED: u8 = 0x44;
const BENCH_ISSUER_KEY_SEED: u8 = 0x55;
const DEFAULT_COUNTS: &str = "1000,10000,100000";
const DEFAULT_ITERATIONS: &str = "40";
const DEFAULT_CONCURRENCY: &str = "1,16,64";

fn bench_config() -> ServiceConfig {
    let root = "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY";
    let mut config = ServiceConfig::default();
    config.service.listen = "127.0.0.1:0".into();
    config.service.root_controller = root.into();
    config.storage.url = "sqlite://:memory:".into();
    config.genesis.root_controller = root.into();
    config.genesis.mode = "if-empty".into();
    config.genesis.participants = vec![GenesisParticipant {
        participant_id: 0,
        controller_did: "did:web:identity.example.com:chain-owner".into(),
        operator: root.into(),
        chain_role: ChainRole::ChainOwner,
        business_types: vec![],
        authorized_domains: vec![],
        active: true,
    }];
    config.attestation.seed_hex = "11".repeat(32);
    config
}

struct SeededState {
    state: Arc<AppState>,
    hot_anchor_id: String,
    hot_subject_query: String,
    host_id: String,
}

impl SeededState {
    fn hot_uris(&self) -> Vec<(&'static str, String)> {
        vec![
            ("health", "/health".into()),
            (
                "anchor_attested",
                format!("/anchors/{}/attested?nonce=p0-baseline", self.hot_anchor_id),
            ),
            (
                "anchors_by_subject",
                format!("/anchors?subject={}", self.hot_subject_query),
            ),
            (
                "service_attested",
                format!("/services/{SERVICE_ID}/attested?nonce=p0-baseline"),
            ),
            (
                "service_host_binding_attested",
                format!(
                    "/services/{SERVICE_ID}/host-bindings/{}/attested?nonce=p0-baseline",
                    self.host_id
                ),
            ),
        ]
    }
}

async fn seeded_state(anchor_count: usize) -> SeededState {
    assert!(anchor_count > 0, "anchor count must be positive");
    let state = AppState::new(bench_config()).unwrap();

    let host_id = encode_did_key(&[BENCH_HOST_KEY_SEED; 32]);
    let host_hkb = HostKeyBinding {
        profile: HOST_KEY_BINDING_PROFILE.into(),
        host_id: host_id.clone(),
        issued_at: 1,
        valid_from: None,
        valid_until: None,
        host_root_scheme: HOST_ROOT_SCHEME,
        host_fingerprint_provider: "baseline.provider".into(),
        signature: vec![0u8; 64],
    };
    let host_hkb_hash = host_hkb.binding_hash();
    let host_anchor = HostIdentityAnchor {
        claim: HostIdentityAnchorClaim {
            profile: HOST_IDENTITY_ANCHOR_PROFILE.into(),
            host_key_binding: host_hkb.clone(),
            initial_authority_host_bindings: Vec::new(),
        },
        host_proof: HostExecutionProof {
            profile: HOST_EXECUTION_PROOF_PROFILE.into(),
            purpose: HOST_IDENTITY_ANCHOR_PURPOSE.into(),
            payload_hash: format!("blake2b:{}", "00".repeat(32)),
            host_id: host_id.clone(),
            host_key_binding_hash: host_hkb_hash.clone(),
            issued_at: 1,
            nonce: "00".repeat(32),
            signature: vec![0u8; 64],
        },
    };
    let claims = HostBindingClaims {
        issuer: encode_did_key(&[BENCH_ISSUER_KEY_SEED; 32]),
        subject_kind: "service".into(),
        subject_id: SERVICE_ID.into(),
        host_id: host_id.clone(),
        role: None,
        scope: None,
        workspace: None,
        valid_from: 1,
        valid_until: None,
        binding_state: HostBindingState::Active,
        initial_host_key_binding_hash: host_hkb_hash.clone(),
        issuer_host: HostRef::from_binding(&host_hkb),
    };
    let claims_json = serde_json::to_string(&claims).unwrap();
    let binding_hash = claims.binding_hash().unwrap();
    let host_anchor_id = format!("0x{:064x}", anchor_count as u64 + 1);
    let host_public_payload = serde_json::to_value(&host_anchor).unwrap();

    let mut guard = state.state.write().await;
    let mut snapshot = (**guard).clone();
    {
        let live = snapshot.state_mut();
        for index in 0..anchor_count {
            let anchor_id = format!("0x{:064x}", index as u64 + 1);
            live.anchors.insert(
                anchor_id.clone(),
                AnchorRecord {
                    anchor_id,
                    anchor_type: AnchorType::EmailBinding,
                    submitter_id: 0,
                    issuer_did: SERVICE_ID.into(),
                    delegated_by_did: None,
                    payload_hash: format!("blake2b:{:064x}", index + 1),
                    revoked: false,
                    created_at: 1_700_000_000,
                    valid_until: 0,
                    subject: Some(AnchorSubject::Email(format!("bench-{index}@bench.example"))),
                    public_payload: None,
                    service_id: Some(SERVICE_ID.into()),
                    profile: None,
                    issuer_host: None,
                    issuer_host_proof: None,
                    subject_host: None,
                },
            );
        }
        live.service_identities.insert(
            SERVICE_ID.into(),
            ServiceIdentity {
                service_id: SERVICE_ID.into(),
                service_name: Some("bench".into()),
                service_kind: ServiceKind::BaseGateway,
                role_bindings: Vec::new(),
                state: ServiceIdentityState::Active,
            },
        );
        live.host_bindings.insert(
            binding_hash.clone(),
            HostBindingRecord {
                binding_hash: binding_hash.clone(),
                subject_kind: "service".into(),
                subject_id: SERVICE_ID.into(),
                host_id: host_id.clone(),
                issuer_did: claims.issuer.clone(),
                claims_json,
                valid_until: None,
                state: "active".into(),
                created_at: 1,
                updated_at: 1,
                revoked_at: None,
            },
        );
        live.anchors.insert(
            host_anchor_id.clone(),
            AnchorRecord {
                anchor_id: host_anchor_id.clone(),
                anchor_type: AnchorType::HostIdentityAnchor,
                submitter_id: 0,
                issuer_did: host_id.clone(),
                delegated_by_did: None,
                payload_hash: host_hkb_hash.clone(),
                revoked: false,
                created_at: 1,
                valid_until: 0,
                subject: Some(AnchorSubject::Host(host_id.clone())),
                public_payload: Some(host_public_payload),
                service_id: None,
                profile: Some(HOST_IDENTITY_ANCHOR_PROFILE.into()),
                issuer_host: None,
                issuer_host_proof: None,
                subject_host: None,
            },
        );
        live.next_anchor_seq = anchor_count as u64 + 1;
        live.rebuild_anchor_subject_index();
    }
    snapshot.refresh_hash();
    *guard = Arc::new(snapshot);
    drop(guard);

    SeededState {
        state,
        hot_anchor_id: format!("0x{:064x}", anchor_count as u64),
        hot_subject_query: format!("bench-{}%40bench.example", anchor_count - 1),
        host_id,
    }
}

fn request(uri: &str) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .unwrap()
}

async fn assert_read_ok(app: &Router, uri: &str) {
    let response = app.clone().oneshot(request(uri)).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK, "GET {uri}");
}

#[derive(Debug, Clone, Copy)]
struct Stats {
    p50: f64,
    p95: f64,
    p99: f64,
    mean: f64,
}

fn stats(mut samples: Vec<f64>) -> Stats {
    assert!(!samples.is_empty());
    samples.sort_by(|left, right| left.partial_cmp(right).unwrap());
    let pick = |percentile: f64| -> f64 {
        let index = ((samples.len() as f64 * percentile).ceil() as usize)
            .saturating_sub(1)
            .min(samples.len() - 1);
        samples[index]
    };
    Stats {
        p50: pick(0.50),
        p95: pick(0.95),
        p99: pick(0.99),
        mean: samples.iter().sum::<f64>() / samples.len() as f64,
    }
}

async fn measure_sequential(app: &Router, uri: &str, iterations: usize) -> Stats {
    for _ in 0..3 {
        assert_read_ok(app, uri).await;
    }
    let mut samples = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let started = Instant::now();
        assert_read_ok(app, uri).await;
        samples.push(started.elapsed().as_secs_f64() * 1_000_000.0);
    }
    stats(samples)
}

async fn measure_concurrent(
    state: &Arc<AppState>,
    uri: &str,
    concurrency: usize,
    per_task: usize,
) -> (f64, usize, Stats) {
    let barrier = Arc::new(tokio::sync::Barrier::new(concurrency));
    let started = Instant::now();
    let mut tasks = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let state = state.clone();
        let uri = uri.to_string();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            let app = router(state);
            barrier.wait().await;
            let mut samples = Vec::with_capacity(per_task);
            for _ in 0..per_task {
                let started = Instant::now();
                let response = app.clone().oneshot(request(&uri)).await.unwrap();
                assert_eq!(response.status(), StatusCode::OK, "GET {uri}");
                samples.push(started.elapsed().as_secs_f64() * 1_000_000.0);
            }
            samples
        }));
    }
    let mut samples = Vec::new();
    for task in tasks {
        samples.extend(task.await.unwrap());
    }
    let elapsed = started.elapsed().as_secs_f64();
    let total = samples.len();
    (total as f64 / elapsed, total, stats(samples))
}

fn parse_list(name: &str, default: &str) -> Vec<usize> {
    std::env::var(name)
        .unwrap_or_else(|_| default.to_string())
        .split(',')
        .filter(|value| !value.trim().is_empty())
        .map(|value| {
            value
                .trim()
                .parse::<usize>()
                .unwrap_or_else(|_| panic!("{name}: invalid integer `{value}`"))
        })
        .collect()
}

fn build_profile() -> &'static str {
    if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    }
}

#[cfg(target_os = "linux")]
fn rss_kib() -> Option<u64> {
    let statm = std::fs::read_to_string("/proc/self/statm").ok()?;
    let resident_pages: u64 = statm.split_whitespace().nth(1)?.parse().ok()?;
    Some(resident_pages * 4)
}

#[cfg(target_os = "macos")]
fn rss_kib() -> Option<u64> {
    let output = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    String::from_utf8(output.stdout).ok()?.trim().parse().ok()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn rss_kib() -> Option<u64> {
    None
}

#[tokio::test]
async fn synthetic_state_serves_every_hot_read() {
    let seeded = seeded_state(32).await;
    let app = router(seeded.state.clone());
    for (label, uri) in seeded.hot_uris() {
        let response = app.clone().oneshot(request(&uri)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{label}: GET {uri}");
    }
    let response = app
        .clone()
        .oneshot(request(&format!(
            "/anchors?subject={}",
            seeded.hot_subject_query
        )))
        .await
        .unwrap();
    let body = axum::body::to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(value.as_array().unwrap().len(), 1);
    assert_eq!(value[0]["anchor_id"], seeded.hot_anchor_id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "manual P0 baseline; run with --ignored --nocapture"]
async fn synthetic_read_path_baseline() {
    let counts = parse_list("CHAIN_OWNER_BASELINE_COUNTS", DEFAULT_COUNTS);
    let iterations = std::env::var("CHAIN_OWNER_BASELINE_ITERATIONS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or_else(|| DEFAULT_ITERATIONS.parse().unwrap());
    let concurrency = parse_list("CHAIN_OWNER_BASELINE_CONCURRENCY", DEFAULT_CONCURRENCY);
    let threads = std::thread::available_parallelism()
        .map(|value| value.get())
        .unwrap_or(0);
    println!(
        "P0 build profile={} os={} arch={} available_parallelism={} iterations={} counts={:?} concurrency={:?}",
        build_profile(),
        std::env::consts::OS,
        std::env::consts::ARCH,
        threads,
        iterations,
        counts,
        concurrency
    );

    for anchor_count in counts {
        let seeded = seeded_state(anchor_count).await;
        let snapshot = seeded.state.snapshot().await;

        let json_started = Instant::now();
        let state_json = serde_json::to_string(snapshot.state()).unwrap();
        let json_ms = json_started.elapsed().as_secs_f64() * 1_000.0;

        let hash_started = Instant::now();
        let hash = snapshot.state().hash();
        let hash_ms = hash_started.elapsed().as_secs_f64() * 1_000.0;

        let clone_started = Instant::now();
        // `snapshot` is an `Arc<StateSnapshot>`; clone the snapshot itself (deep State clone).
        let cloned = std::hint::black_box(snapshot.as_ref().clone());
        let clone_ms = clone_started.elapsed().as_secs_f64() * 1_000.0;
        drop(cloned);

        let snapshot_started = Instant::now();
        for _ in 0..1_000 {
            std::hint::black_box(seeded.state.snapshot().await);
        }
        let snapshot_arc_us = snapshot_started.elapsed().as_secs_f64() * 1_000_000.0 / 1_000.0;

        println!(
            "P0 state anchors={anchor_count} json_bytes={} hash_prefix={} hash_ms={hash_ms:.2} clone_ms={clone_ms:.2} snapshot_arc_us={snapshot_arc_us:.3} json_ms={json_ms:.2} rss_kib={}",
            state_json.len(),
            &hash[..hash.len().min(23)],
            rss_kib().map_or("unknown".to_string(), |value| value.to_string())
        );

        let app = router(seeded.state.clone());
        for (label, uri) in seeded.hot_uris() {
            let stats = measure_sequential(&app, &uri, iterations).await;
            println!(
                "P0 latency anchors={anchor_count} endpoint={label} n={iterations} p50_us={:.1} p95_us={:.1} p99_us={:.1} mean_us={:.1}",
                stats.p50, stats.p95, stats.p99, stats.mean
            );
        }

        let per_task = (iterations / 4).max(1);
        for (label, uri) in seeded.hot_uris() {
            if label != "health" && label != "anchor_attested" {
                continue;
            }
            for &level in &concurrency {
                let (qps, total, stats) =
                    measure_concurrent(&seeded.state, &uri, level, per_task).await;
                println!(
                    "P0 concurrency anchors={anchor_count} endpoint={label} concurrency={level} requests={total} qps={qps:.1} p50_us={:.1} p95_us={:.1} p99_us={:.1}",
                    stats.p50, stats.p95, stats.p99
                );
            }
        }
    }
}
