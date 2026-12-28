//! Centralized backend: governance writes go to the HTTP service with the
//! `chain-sdk` wire signature; reads/self anchor writes use the wrapped
//! `chain-sdk` Centralized client.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use chain_sdk::did_sdk::host::{HostBindingClaims, HostExecutionProof, PrincipalHostBinding};
use chain_sdk::did_sdk::{AuthorityDelegation, ServiceIdentityBinding};
use chain_sdk::keyvault_core::KeyVault;
use chain_sdk::{
    AnchorType, AssertionPurpose, BusinessType, ChainRole, ChainSdk, ChainSdkError,
    Ed25519Signature, ServiceIdentity, ServiceKind, ServiceRoleBinding,
};
use reqwest::{Client, StatusCode, Url};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::ChainOwnerConfig;
use crate::error::ChainOwnerError;
use crate::governance::{prepare_registration as build_challenge, validate_owner_identity};
use crate::keys::OwnerKeys;
use crate::proof::{DEFAULT_MAX_CLOCK_SKEW_SECS, encode_signature_hex};
use crate::sdk::{ChainOwnerSdk, PersonProviderRegistryAdmin, ServiceRegistryAdmin};
use crate::types::{
    HostBindingStatus, OwnerIdentity, PersonProviderInput, PersonProviderRecord,
    RegistrationChallenge, RegistrationFields, ServiceAuthorityRecord, ServiceRegistryRecord,
};
use crate::wire::{
    AnchorIdResponse, DeactivateParticipantBody, DelegatedAnchorBody, ForceUpdateControllerDidBody,
    HostBindingIssueBody, HostBindingOfferResponse, NextParticipantIdResponse,
    ParticipantHostBindingOfferBody, ParticipantIdResponse, PersonProviderRevisionBody,
    RegisterAnchorTypeBody, RegisterParticipantBody, RegisterPersonProviderBody,
    RegisterServiceAuthorityBody, RegisterServiceBody, RegisterServiceRoleBindingBody,
    ServiceErrorBody, ServiceHostBindingOfferBody, UpdateOperatorBody, UpdatePersonProviderBody,
};

/// Centralized HTTP chain-owner SDK.
pub struct CentralizedChainOwnerSdk {
    owner: OwnerIdentity,
    keys: OwnerKeys,
    inner: Arc<dyn ChainSdk>,
    endpoint: String,
    http: Client,
}

pub(crate) async fn build_with_vault(
    config: &ChainOwnerConfig,
    vault: Arc<dyn KeyVault>,
) -> Result<Arc<dyn ChainOwnerSdk>, ChainOwnerError> {
    let chain_config = config.to_chain_sdk_config();
    let inner = chain_sdk::build_centralized_chain_sdk_with_vault(&chain_config, vault.clone())?;
    let record = match inner.get_participant(config.owner.participant_id).await {
        Ok(record) => record,
        Err(ChainSdkError::ParticipantNotFound(_)) => {
            return Err(ChainOwnerError::OwnerNotRegistered);
        }
        Err(error) => return Err(ChainOwnerError::ChainSdk(error)),
    };
    validate_owner_identity(&record, &config.owner)?;
    let keys = OwnerKeys::new(
        vault,
        &config.key_vault.keys.operator,
        &config.key_vault.keys.participant_did,
    )?;
    let http = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|error| ChainOwnerError::ConfigError(format!("build HTTP client: {error}")))?;
    Ok(Arc::new(CentralizedChainOwnerSdk {
        owner: config.owner.clone(),
        keys,
        inner,
        endpoint: config
            .centralized_endpoint
            .trim_end_matches('/')
            .to_string(),
        http,
    }))
}

impl CentralizedChainOwnerSdk {
    async fn signed_post<T: Serialize>(
        &self,
        op: &str,
        path: &str,
        body: &T,
    ) -> Result<reqwest::Response, ChainOwnerError> {
        let url = self.url(path)?;
        let path_and_query = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        let canonical = chain_sdk::canonical_json(body)?;
        let timestamp = chain_sdk::request_auth::current_request_timestamp();
        let nonce = chain_sdk::request_auth::generate_request_nonce()?;
        let payload = chain_sdk::request_auth::request_signing_input(
            "POST",
            &path_and_query,
            op,
            timestamp,
            &nonce,
            &canonical,
        );
        let signature = self.keys.sign_extrinsic(&payload).await?;
        let response = self
            .http
            .post(url)
            .header("content-type", "application/json")
            .header(
                chain_sdk::request_auth::HEADER_VERSION,
                chain_sdk::request_auth::REQUEST_AUTH_VERSION,
            )
            .header(
                chain_sdk::request_auth::HEADER_TIMESTAMP,
                timestamp.to_string(),
            )
            .header(chain_sdk::request_auth::HEADER_NONCE, nonce)
            .header("x-chain-signer", &self.keys.chain_account.0)
            .header("x-chain-signature", hex::encode(&signature.0))
            .header("x-chain-op", op)
            .body(canonical)
            .send()
            .await
            .map_err(|error| {
                ChainOwnerError::ChainSdk(ChainSdkError::NetworkError(error.to_string()))
            })?;
        if response.status().is_success() {
            return Ok(response);
        }
        Err(map_error(response, None).await)
    }

    fn url(&self, path: &str) -> Result<Url, ChainOwnerError> {
        Url::parse(&format!("{}{}", self.endpoint, path))
            .map_err(|error| ChainOwnerError::ConfigError(format!("invalid endpoint: {error}")))
    }

    fn path(&self, segments: &[&str]) -> Result<String, ChainOwnerError> {
        let mut path = String::new();
        for segment in segments {
            if segment.is_empty() {
                return Err(ChainOwnerError::InvalidArgument(
                    "HTTP path segment must not be empty".into(),
                ));
            }
            path.push('/');
            path.push_str(&encode_path_segment(segment)?);
        }
        Ok(path)
    }
}

async fn parse_json<T: DeserializeOwned>(
    response: reqwest::Response,
) -> Result<T, ChainOwnerError> {
    response
        .json::<T>()
        .await
        .map_err(|error| ChainOwnerError::ChainSdk(ChainSdkError::NetworkError(error.to_string())))
}

async fn map_error(response: reqwest::Response, participant_id: Option<u32>) -> ChainOwnerError {
    let status = response.status().as_u16();
    let text = response.text().await.unwrap_or_default();
    let parsed = serde_json::from_str::<ServiceErrorBody>(&text).ok();
    let Some(error) = parsed else {
        return ChainOwnerError::Service {
            status,
            code: "HTTP".into(),
            message: format!("HTTP {status}: {text}"),
        };
    };
    map_code(status, &error, participant_id)
}

fn map_code(status: u16, error: &ServiceErrorBody, participant_id: Option<u32>) -> ChainOwnerError {
    let message = if error.message.is_empty() {
        error.code.clone()
    } else {
        error.message.clone()
    };
    match error.code.as_str() {
        "NOT_CHAIN_OWNER" | "UNAUTHORIZED" => ChainOwnerError::NotChainOwner,
        "INVALID_DID_SIGNATURE" => ChainOwnerError::InvalidDidSignature(message),
        "INVALID_OPERATOR_SIGNATURE" => ChainOwnerError::InvalidOperatorSignature(message),
        "INVALID_DELEGATION_SIGNATURE" => ChainOwnerError::InvalidDelegationSignature(message),
        "INVALID_AUTHORITY_DELEGATION" => ChainOwnerError::InvalidAuthorityDelegation(message),
        "ISSUER_NOT_AUTHORIZED" => ChainOwnerError::IssuerNotAuthorizedForVcType(message),
        "PARTICIPANT_ALREADY_EXISTS" | "DID_ALREADY_BOUND" | "OPERATOR_ALREADY_BOUND" => {
            ChainOwnerError::ParticipantAlreadyExists(message.clone(), message)
        }
        "PROOF_EXPIRED" => ChainOwnerError::ProofExpired,
        "PROOF_REPLAY" => ChainOwnerError::ProofReplay,
        "BINDING_ID_REPLAY" => ChainOwnerError::BindingIdReplay,
        "PARTICIPANT_NOT_FOUND" => match participant_id {
            Some(id) => ChainOwnerError::ChainSdk(ChainSdkError::ParticipantNotFound(id)),
            None => ChainOwnerError::Service {
                status,
                code: error.code.clone(),
                message,
            },
        },
        "PARTICIPANT_INACTIVE" => match participant_id {
            Some(id) => ChainOwnerError::ChainSdk(ChainSdkError::ParticipantInactive(id)),
            None => ChainOwnerError::Service {
                status,
                code: error.code.clone(),
                message,
            },
        },
        "ANCHOR_TYPE_NOT_REGISTERED" => {
            let anchor_type = error
                .details
                .as_ref()
                .and_then(|details| details.get("anchor_type"))
                .and_then(|value| serde_json::from_value::<AnchorType>(value.clone()).ok());
            match anchor_type {
                Some(anchor_type) => {
                    ChainOwnerError::ChainSdk(ChainSdkError::AnchorTypeNotRegistered(anchor_type))
                }
                None => ChainOwnerError::Service {
                    status,
                    code: error.code.clone(),
                    message,
                },
            }
        }
        _ => ChainOwnerError::Service {
            status,
            code: error.code.clone(),
            message,
        },
    }
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[async_trait]
impl ChainOwnerSdk for CentralizedChainOwnerSdk {
    fn chain_sdk(&self) -> &Arc<dyn ChainSdk> {
        &self.inner
    }

    fn owner_participant_id(&self) -> u32 {
        self.owner.participant_id
    }

    fn owner_controller_did(&self) -> &str {
        &self.owner.controller_did
    }

    fn owner_operator(&self) -> &str {
        &self.owner.operator
    }

    async fn register_participant(
        &self,
        controller_did: &str,
        operator: &str,
        chain_role: ChainRole,
        business_types: Vec<BusinessType>,
        authorized_domains: Vec<String>,
        did_signature: &[u8],
    ) -> Result<u32, ChainOwnerError> {
        let body = RegisterParticipantBody {
            controller_did: controller_did.to_string(),
            operator: operator.to_string(),
            chain_role,
            business_types,
            authorized_domains,
            did_signature: encode_signature_hex(did_signature),
        };
        let response = self
            .signed_post("register_participant", "/participants", &body)
            .await?;
        let parsed: ParticipantIdResponse = parse_json(response).await?;
        Ok(parsed.participant_id)
    }

    async fn deactivate_participant(&self, participant_id: u32) -> Result<(), ChainOwnerError> {
        let body = DeactivateParticipantBody {};
        let path = format!("/participants/{participant_id}/deactivate");
        self.signed_post("deactivate_participant", &path, &body)
            .await?;
        Ok(())
    }

    async fn update_authorized_domains(
        &self,
        participant_id: u32,
        domains: Vec<String>,
    ) -> Result<(), ChainOwnerError> {
        let path = format!("/participants/{participant_id}/domains");
        self.signed_post(
            "update_authorized_domains",
            &path,
            &serde_json::json!({ "domains": domains }),
        )
        .await?;
        Ok(())
    }

    async fn register_anchor_type(&self, anchor_type: AnchorType) -> Result<(), ChainOwnerError> {
        let body = RegisterAnchorTypeBody { anchor_type };
        self.signed_post("register_anchor_type", "/anchor-types", &body)
            .await?;
        Ok(())
    }

    async fn update_operator(
        &self,
        participant_id: u32,
        new_operator: &str,
        new_operator_signature: &[u8],
    ) -> Result<(), ChainOwnerError> {
        let body = UpdateOperatorBody {
            new_operator: new_operator.to_string(),
            new_operator_signature: encode_signature_hex(new_operator_signature),
        };
        let path = format!("/participants/{participant_id}/operator");
        self.signed_post("update_operator", &path, &body).await?;
        Ok(())
    }

    async fn force_update_controller_did(
        &self,
        participant_id: u32,
        new_controller_did: &str,
        new_did_signature: &[u8],
    ) -> Result<(), ChainOwnerError> {
        let body = ForceUpdateControllerDidBody {
            new_controller_did: new_controller_did.to_string(),
            new_did_signature: encode_signature_hex(new_did_signature),
        };
        let path = format!("/participants/{participant_id}/force-controller-did");
        self.signed_post("force_update_controller_did", &path, &body)
            .await?;
        Ok(())
    }

    async fn submit_delegated_anchor(
        &self,
        issuer_did: &str,
        subject_did: &str,
        vc_type: &str,
        vc_hash: &str,
        authorization_signature: &[u8],
        valid_until: u64,
    ) -> Result<String, ChainOwnerError> {
        let body = DelegatedAnchorBody {
            issuer_did: issuer_did.to_string(),
            subject_did: subject_did.to_string(),
            vc_type: vc_type.to_string(),
            vc_hash: vc_hash.to_string(),
            authorization_signature: encode_signature_hex(authorization_signature),
            valid_until,
        };
        let response = self
            .signed_post("submit_delegated_anchor", "/delegated-anchors", &body)
            .await?;
        let parsed: AnchorIdResponse = parse_json(response).await?;
        Ok(parsed.anchor_id)
    }

    async fn next_participant_id(&self) -> Result<u32, ChainOwnerError> {
        let url = self.url("/participants/next-id")?;
        let response = self.http.get(url).send().await.map_err(|error| {
            ChainOwnerError::ChainSdk(ChainSdkError::NetworkError(error.to_string()))
        })?;
        if response.status() == StatusCode::NOT_FOUND {
            let participants = self.inner.list_participants().await?;
            return Ok(participants
                .iter()
                .map(|record| record.participant_id)
                .max()
                .map_or(0, |id| id.saturating_add(1)));
        }
        if !response.status().is_success() {
            return Err(map_error(response, None).await);
        }
        let parsed: NextParticipantIdResponse = parse_json(response).await?;
        Ok(parsed.participant_id)
    }

    async fn prepare_registration(
        &self,
        controller_did: &str,
        operator: &str,
        chain_role: ChainRole,
        business_types: Vec<BusinessType>,
        authorized_domains: Vec<String>,
    ) -> Result<RegistrationChallenge, ChainOwnerError> {
        let participant_id = self.next_participant_id().await?;
        let fields = RegistrationFields {
            participant_id,
            controller_did: controller_did.to_string(),
            operator: operator.to_string(),
            chain_role,
            business_types,
            authorized_domains,
        };
        build_challenge(&fields, now_unix(), DEFAULT_MAX_CLOCK_SKEW_SECS)
    }

    async fn sign_owner_assertion(
        &self,
        payload: &[u8],
        purpose: AssertionPurpose,
    ) -> Result<Ed25519Signature, ChainOwnerError> {
        self.keys.sign_owner_assertion(payload, purpose).await
    }
}

impl CentralizedChainOwnerSdk {
    async fn get_person_provider_json<T: DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<T, ChainOwnerError> {
        let url = self.url(path)?;
        let response = self.http.get(url).send().await.map_err(|error| {
            ChainOwnerError::ChainSdk(ChainSdkError::NetworkError(error.to_string()))
        })?;
        if !response.status().is_success() {
            return Err(map_error(response, None).await);
        }
        parse_json(response).await
    }
}

#[async_trait]
impl PersonProviderRegistryAdmin for CentralizedChainOwnerSdk {
    async fn register_person_provider(
        &self,
        provider_id: &str,
        provider: &PersonProviderInput,
    ) -> Result<PersonProviderRecord, ChainOwnerError> {
        let body = RegisterPersonProviderBody {
            provider_id: provider_id.to_string(),
            provider: provider.clone(),
        };
        let response = self
            .signed_post("register_person_provider", "/person-providers", &body)
            .await?;
        parse_json(response).await
    }

    async fn update_person_provider(
        &self,
        provider_id: &str,
        provider: &PersonProviderInput,
        expected_revision: Option<u64>,
    ) -> Result<PersonProviderRecord, ChainOwnerError> {
        let body = UpdatePersonProviderBody {
            provider: provider.clone(),
            expected_revision,
        };
        let path = self.path(&["person-providers", provider_id, "update"])?;
        let response = self
            .signed_post("update_person_provider", &path, &body)
            .await?;
        parse_json(response).await
    }

    async fn suspend_person_provider(
        &self,
        provider_id: &str,
        expected_revision: Option<u64>,
    ) -> Result<PersonProviderRecord, ChainOwnerError> {
        let path = self.path(&["person-providers", provider_id, "suspend"])?;
        let body = PersonProviderRevisionBody { expected_revision };
        let response = self
            .signed_post("suspend_person_provider", &path, &body)
            .await?;
        parse_json(response).await
    }

    async fn activate_person_provider(
        &self,
        provider_id: &str,
        expected_revision: Option<u64>,
    ) -> Result<PersonProviderRecord, ChainOwnerError> {
        let path = self.path(&["person-providers", provider_id, "activate"])?;
        let body = PersonProviderRevisionBody { expected_revision };
        let response = self
            .signed_post("activate_person_provider", &path, &body)
            .await?;
        parse_json(response).await
    }

    async fn revoke_person_provider(
        &self,
        provider_id: &str,
        expected_revision: Option<u64>,
    ) -> Result<PersonProviderRecord, ChainOwnerError> {
        let path = self.path(&["person-providers", provider_id, "revoke"])?;
        let body = PersonProviderRevisionBody { expected_revision };
        let response = self
            .signed_post("revoke_person_provider", &path, &body)
            .await?;
        parse_json(response).await
    }

    async fn set_default_person_provider(
        &self,
        provider_id: &str,
        expected_revision: Option<u64>,
    ) -> Result<PersonProviderRecord, ChainOwnerError> {
        let path = self.path(&["person-providers", provider_id, "default"])?;
        let body = PersonProviderRevisionBody { expected_revision };
        let response = self
            .signed_post("set_default_person_provider", &path, &body)
            .await?;
        parse_json(response).await
    }

    async fn person_providers(&self) -> Result<Vec<PersonProviderRecord>, ChainOwnerError> {
        self.get_person_provider_json("/person-providers").await
    }

    async fn person_provider(
        &self,
        provider_id: &str,
    ) -> Result<PersonProviderRecord, ChainOwnerError> {
        let path = self.path(&["person-providers", provider_id])?;
        self.get_person_provider_json(&path).await
    }

    async fn default_person_provider(
        &self,
    ) -> Result<Option<PersonProviderRecord>, ChainOwnerError> {
        let url = self.url("/person-providers/default")?;
        let response = self.http.get(url).send().await.map_err(|error| {
            ChainOwnerError::ChainSdk(ChainSdkError::NetworkError(error.to_string()))
        })?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(map_error(response, None).await);
        }
        parse_json(response).await.map(Some)
    }
}

#[async_trait]
impl ServiceRegistryAdmin for CentralizedChainOwnerSdk {
    async fn approve_platform_authority(
        &self,
        credential: &AuthorityDelegation,
    ) -> Result<ServiceAuthorityRecord, ChainOwnerError> {
        let body = RegisterServiceAuthorityBody {
            credential: credential.clone(),
        };
        let response = self
            .signed_post("approve_platform_authority", "/service-authorities", &body)
            .await?;
        parse_json(response).await
    }

    async fn register_service(
        &self,
        service_id: &str,
        service_name: Option<&str>,
        service_kind: ServiceKind,
    ) -> Result<ServiceRegistryRecord, ChainOwnerError> {
        let body = RegisterServiceBody {
            service_id: service_id.to_string(),
            service_name: service_name.map(str::to_string),
            service_kind,
        };
        let response = self
            .signed_post("register_service", "/services", &body)
            .await?;
        parse_json(response).await
    }

    async fn register_service_role_binding(
        &self,
        credential: &ServiceIdentityBinding,
    ) -> Result<ServiceRoleBinding, ChainOwnerError> {
        let service_id = credential.claims.service_id.clone();
        let body = RegisterServiceRoleBindingBody {
            credential: credential.clone(),
        };
        let path = self.path(&["services", &service_id, "role-bindings"])?;
        let response = self
            .signed_post("register_service_role_binding", &path, &body)
            .await?;
        parse_json(response).await
    }

    async fn revoke_service_role_binding(
        &self,
        service_id: &str,
        verification_method: &str,
    ) -> Result<(), ChainOwnerError> {
        let path = self.path(&[
            "services",
            service_id,
            "role-bindings",
            verification_method,
            "revoke",
        ])?;
        self.signed_post("revoke_service_role_binding", &path, &serde_json::json!({}))
            .await?;
        Ok(())
    }

    async fn revoke_service(&self, service_id: &str) -> Result<(), ChainOwnerError> {
        let path = self.path(&["services", service_id, "revoke"])?;
        self.signed_post("revoke_service", &path, &serde_json::json!({}))
            .await?;
        Ok(())
    }

    async fn service_identity(&self, service_id: &str) -> Result<ServiceIdentity, ChainOwnerError> {
        let url = self.url(&self.path(&["services", service_id])?)?;
        let response = self.http.get(url).send().await.map_err(|error| {
            ChainOwnerError::ChainSdk(ChainSdkError::NetworkError(error.to_string()))
        })?;
        if !response.status().is_success() {
            return Err(map_error(response, None).await);
        }
        parse_json(response).await
    }

    async fn offer_service_host_binding(
        &self,
        service_id: &str,
        host_id: &str,
        initial_host_key_binding_hash: &str,
    ) -> Result<HostBindingClaims, ChainOwnerError> {
        let body = ServiceHostBindingOfferBody {
            service_id: service_id.to_string(),
            host_id: host_id.to_string(),
            initial_host_key_binding_hash: initial_host_key_binding_hash.to_string(),
        };
        let response = self
            .signed_post(
                "offer_service_host_binding",
                "/service-host-bindings/offer",
                &body,
            )
            .await?;
        let parsed: HostBindingOfferResponse = parse_json(response).await?;
        Ok(parsed.claims)
    }

    async fn issue_service_host_binding(
        &self,
        claims: &HostBindingClaims,
        host_acceptance: &HostExecutionProof,
    ) -> Result<PrincipalHostBinding, ChainOwnerError> {
        let body = HostBindingIssueBody {
            claims: claims.clone(),
            host_acceptance: host_acceptance.clone(),
        };
        let response = self
            .signed_post(
                "issue_service_host_binding",
                "/service-host-bindings",
                &body,
            )
            .await?;
        parse_json(response).await
    }

    async fn service_host_binding_status(
        &self,
        binding_hash: &str,
    ) -> Result<HostBindingStatus, ChainOwnerError> {
        let path = self.path(&["service-host-bindings", binding_hash, "status"])?;
        let url = self.url(&path)?;
        let response = self.http.get(url).send().await.map_err(|error| {
            ChainOwnerError::ChainSdk(ChainSdkError::NetworkError(error.to_string()))
        })?;
        if !response.status().is_success() {
            return Err(map_error(response, None).await);
        }
        parse_json(response).await
    }

    async fn revoke_service_host_binding(
        &self,
        binding_hash: &str,
    ) -> Result<HostBindingStatus, ChainOwnerError> {
        let path = self.path(&["service-host-bindings", binding_hash, "revoke"])?;
        let response = self
            .signed_post("revoke_service_host_binding", &path, &serde_json::json!({}))
            .await?;
        parse_json(response).await
    }

    async fn offer_participant_host_binding(
        &self,
        participant_id: u32,
        host_id: &str,
        initial_host_key_binding_hash: &str,
    ) -> Result<HostBindingClaims, ChainOwnerError> {
        let body = ParticipantHostBindingOfferBody {
            participant_id,
            host_id: host_id.to_string(),
            initial_host_key_binding_hash: initial_host_key_binding_hash.to_string(),
        };
        let response = self
            .signed_post(
                "offer_participant_host_binding",
                "/participant-host-bindings/offer",
                &body,
            )
            .await?;
        let parsed: HostBindingOfferResponse = parse_json(response).await?;
        Ok(parsed.claims)
    }

    async fn issue_participant_host_binding(
        &self,
        claims: &HostBindingClaims,
        host_acceptance: &HostExecutionProof,
    ) -> Result<PrincipalHostBinding, ChainOwnerError> {
        let body = HostBindingIssueBody {
            claims: claims.clone(),
            host_acceptance: host_acceptance.clone(),
        };
        let response = self
            .signed_post(
                "issue_participant_host_binding",
                "/participant-host-bindings",
                &body,
            )
            .await?;
        parse_json(response).await
    }

    async fn participant_host_binding_status(
        &self,
        binding_hash: &str,
    ) -> Result<HostBindingStatus, ChainOwnerError> {
        let path = self.path(&["participant-host-bindings", binding_hash, "status"])?;
        let url = self.url(&path)?;
        let response = self.http.get(url).send().await.map_err(|error| {
            ChainOwnerError::ChainSdk(ChainSdkError::NetworkError(error.to_string()))
        })?;
        if !response.status().is_success() {
            return Err(map_error(response, None).await);
        }
        parse_json(response).await
    }

    async fn revoke_participant_host_binding(
        &self,
        binding_hash: &str,
    ) -> Result<HostBindingStatus, ChainOwnerError> {
        let path = self.path(&["participant-host-bindings", binding_hash, "revoke"])?;
        let response = self
            .signed_post(
                "revoke_participant_host_binding",
                &path,
                &serde_json::json!({}),
            )
            .await?;
        parse_json(response).await
    }
}

fn encode_path_segment(value: &str) -> Result<String, ChainOwnerError> {
    let mut url = Url::parse("http://placeholder")
        .map_err(|error| ChainOwnerError::ConfigError(format!("URL encoder: {error}")))?;
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|_| ChainOwnerError::ConfigError("URL encoder has no path".into()))?;
        segments.push(value);
    }
    Ok(url.path().trim_start_matches('/').to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::encode_path_segment;

    #[test]
    fn path_segment_encoding_protects_reserved_characters() {
        assert_eq!(
            encode_path_segment("svc/一?b#c").unwrap(),
            "svc%2F%E4%B8%80%3Fb%23c"
        );
        assert_eq!(
            encode_path_segment("did:web:issuer.example.com").unwrap(),
            "did:web:issuer.example.com"
        );
    }
}
