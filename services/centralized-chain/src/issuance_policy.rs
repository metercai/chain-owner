//! Versioned anchor-issuance policy layer.
//!
//! This module deliberately keeps proof/structural checks and issuance policy
//! separate. Proofs, anchor types, service roles and idempotency are checked by
//! the transition before this module is consulted. A policy evaluates the
//! issued anchor's attributes (issuer, subject, service, validity and optional
//! public payload) and can allow, deny, or cap the effective `valid_until`.
//!
//! Policy definitions are immutable for a `(policy_id, version)` pair. Root
//! governance can add definitions, activate a definition for one anchor type,
//! disable the active policy for an anchor type, and list the effective
//! registry. A state without the optional field uses the built-in v1 defaults.
//! An active reference that cannot be resolved is a fail-closed state.

use std::collections::BTreeMap;

use chain_owner_sdk::governance::business_type_str;
use chain_sdk::{AnchorSubject, AnchorType, BusinessType, ChainRole, ParticipantRecord};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// Built-in v1 policy: EmailBinding is structural only.
pub const EMAIL_BINDING_STRUCTURAL_POLICY_ID: &str = "email-binding-structural";
/// Built-in v1 policy: DomainControl requires an issuer-authorized domain.
pub const DOMAIN_CONTROL_AUTHORIZED_DOMAINS_POLICY_ID: &str = "domain-control-authorized-domains";
/// Version of the built-in definitions.
pub const DEFAULT_ISSUANCE_POLICY_VERSION: u64 = 1;

/// A reference to one immutable `(policy_id, version)` definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuancePolicyRef {
    /// Stable policy family identifier.
    pub policy_id: String,
    /// Monotonic version within the policy family.
    pub version: u64,
}

/// The active policy binding for an anchor type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuancePolicyBinding {
    /// Policy family selected for this anchor type.
    pub policy_id: String,
    /// Version selected for this anchor type.
    pub version: u64,
    /// Disabling a binding keeps the reference but fail-closes issuance.
    #[serde(default = "issuance_policy_enabled_default")]
    pub enabled: bool,
}

fn issuance_policy_enabled_default() -> bool {
    true
}

/// Data-driven policy rule used by the built-in evaluator.
///
/// New rule kinds can be added here without changing the create-anchor
/// request shape; the evaluation context is the stable extension point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IssuancePolicyRule {
    /// Check the EmailBinding subject shape only: Email kind, non-empty local
    /// part and non-empty domain. It never consults `authorized_domains`.
    EmailBindingStructural,
    /// Check that the subject domain is in the issuer participant's
    /// `authorized_domains`.
    DomainAuthorizedDomains,
    /// Permit all structurally valid requests for the policy's anchor type.
    AllowAll,
    /// Refuse all requests for the policy's anchor type.
    DenyAll,
}

/// Immutable versioned policy definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuancePolicyDefinition {
    /// Stable policy family identifier.
    pub policy_id: String,
    /// Version within the family; fixed after registration.
    pub version: u64,
    /// Anchor type to which this definition applies (anchor-type scope).
    pub anchor_type: AnchorType,
    /// Human-readable rules summary; not used for evaluation.
    #[serde(default)]
    pub description: String,
    /// Built-in evaluation rule.
    pub rule: IssuancePolicyRule,
    /// If non-empty, the issuer participant's chain role must be one of these.
    #[serde(default)]
    pub required_issuer_roles: Vec<ChainRole>,
    /// If non-empty, the issuer participant's business types must intersect this list.
    #[serde(default)]
    pub required_issuer_business_types: Vec<BusinessType>,
    /// Optional attribute assertions over the evaluation context attributes.
    #[serde(default)]
    pub required_attributes: BTreeMap<String, String>,
    /// Optional absolute upper bound for the effective anchor validity end.
    #[serde(default)]
    pub max_valid_until: Option<u64>,
    /// Registration time; 0 for the built-in v1 definitions.
    #[serde(default)]
    pub created_at: u64,
}

/// Persisted policy registry plus per-anchor-type active bindings.
///
/// `State::issuance_policies` is optional so pre-policy snapshots deserialize
/// with no field and keep their existing state hash. `None` means "use the
/// built-in v1 defaults". Any root policy write materializes this structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuancePolicyState {
    /// Definitions keyed by `policy_id@version`.
    #[serde(default)]
    pub definitions: BTreeMap<String, IssuancePolicyDefinition>,
    /// Active binding keyed by `AnchorType::as_str()`.
    #[serde(default)]
    pub active: BTreeMap<String, IssuancePolicyBinding>,
}

impl Default for IssuancePolicyState {
    fn default() -> Self {
        Self::builtin_defaults()
    }
}

impl IssuancePolicyState {
    /// Return the built-in v1 policy state.
    #[must_use]
    pub fn builtin_defaults() -> Self {
        let email_policy = IssuancePolicyDefinition {
            policy_id: EMAIL_BINDING_STRUCTURAL_POLICY_ID.to_string(),
            version: DEFAULT_ISSUANCE_POLICY_VERSION,
            anchor_type: AnchorType::EmailBinding,
            description:
                "EmailBinding v1 is structural only: Email subject, non-empty local part/domain; no authorized_domains check."
                    .to_string(),
            rule: IssuancePolicyRule::EmailBindingStructural,
            required_issuer_roles: Vec::new(),
            required_issuer_business_types: Vec::new(),
            required_attributes: BTreeMap::new(),
            max_valid_until: None,
            created_at: 0,
        };
        let domain_policy = IssuancePolicyDefinition {
            policy_id: DOMAIN_CONTROL_AUTHORIZED_DOMAINS_POLICY_ID.to_string(),
            version: DEFAULT_ISSUANCE_POLICY_VERSION,
            anchor_type: AnchorType::DomainControl,
            description:
                "DomainControl v1 requires the subject domain to be in the issuer participant's authorized_domains."
                    .to_string(),
            rule: IssuancePolicyRule::DomainAuthorizedDomains,
            required_issuer_roles: Vec::new(),
            required_issuer_business_types: Vec::new(),
            required_attributes: BTreeMap::new(),
            max_valid_until: None,
            created_at: 0,
        };
        let mut definitions = BTreeMap::new();
        for definition in [email_policy, domain_policy] {
            definitions.insert(
                issuance_policy_definition_key(&definition.policy_id, definition.version),
                definition,
            );
        }
        let mut active = BTreeMap::new();
        active.insert(
            AnchorType::EmailBinding.as_str().to_string(),
            IssuancePolicyBinding {
                policy_id: EMAIL_BINDING_STRUCTURAL_POLICY_ID.to_string(),
                version: DEFAULT_ISSUANCE_POLICY_VERSION,
                enabled: true,
            },
        );
        active.insert(
            AnchorType::DomainControl.as_str().to_string(),
            IssuancePolicyBinding {
                policy_id: DOMAIN_CONTROL_AUTHORIZED_DOMAINS_POLICY_ID.to_string(),
                version: DEFAULT_ISSUANCE_POLICY_VERSION,
                enabled: true,
            },
        );
        Self {
            definitions,
            active,
        }
    }

    /// Look up one immutable definition.
    #[must_use]
    pub fn definition(&self, policy_id: &str, version: u64) -> Option<&IssuancePolicyDefinition> {
        self.definitions
            .get(&issuance_policy_definition_key(policy_id, version))
    }
}

/// Key used in the persisted definition map.
#[must_use]
pub fn issuance_policy_definition_key(policy_id: &str, version: u64) -> String {
    format!("{policy_id}@{version}")
}

/// Validate the syntax and scope consistency of a new definition.
pub fn validate_issuance_policy_definition(
    definition: &IssuancePolicyDefinition,
) -> Result<(), String> {
    let id = definition.policy_id.as_str();
    if id.is_empty()
        || id.len() > 64
        || !id.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_' | b'.')
        })
        || !id.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
    {
        return Err("policy_id must be 1..=64 lowercase ASCII letters/digits with '-', '_' or '.' (starting alphanumeric)".into());
    }
    if definition.version == 0 {
        return Err("policy version must be at least 1".into());
    }
    if definition.description.len() > 1024 {
        return Err("policy description must be at most 1024 bytes".into());
    }
    match definition.rule {
        IssuancePolicyRule::EmailBindingStructural
            if definition.anchor_type != AnchorType::EmailBinding =>
        {
            return Err(
                "email_binding_structural policy must be scoped to anchor_type EmailBinding".into(),
            );
        }
        IssuancePolicyRule::DomainAuthorizedDomains
            if definition.anchor_type != AnchorType::DomainControl =>
        {
            return Err(
                "domain_authorized_domains policy must be scoped to anchor_type DomainControl"
                    .into(),
            );
        }
        _ => {}
    }
    if definition.max_valid_until == Some(0) {
        return Err("max_valid_until must be > 0 when present".into());
    }
    Ok(())
}

/// Evaluation context for one anchor-issuance attempt.
///
/// It includes every anchor attribute a policy may inspect today: type,
/// issuer participant, subject, service, requested validity, profile,
/// subject host and optional public payload. `attributes` exposes a flat,
/// string-valued view for attribute rules without freezing a custom schema.
#[derive(Debug, Clone, Copy)]
pub struct IssuancePolicyContext<'a> {
    /// Anchor type being issued.
    pub anchor_type: &'a AnchorType,
    /// Authenticated issuer participant record.
    pub issuer: &'a ParticipantRecord,
    /// Optional anchor subject.
    pub subject: Option<&'a AnchorSubject>,
    /// Optional service scope.
    pub service_id: Option<&'a str>,
    /// Requested validity end (0 = permanent) before policy capping.
    pub valid_until: u64,
    /// Optional anchor profile.
    pub profile: Option<&'a str>,
    /// Optional subject host.
    pub subject_host: Option<&'a str>,
    /// Optional public payload/claims carried by the anchor.
    pub public_payload: Option<&'a Value>,
}

impl IssuancePolicyContext<'_> {
    /// Flat string attribute view for `required_attributes` and future rules.
    #[must_use]
    pub fn attributes(&self) -> BTreeMap<String, String> {
        let mut attributes = BTreeMap::new();
        attributes.insert(
            "anchor_type".to_string(),
            self.anchor_type.as_str().to_string(),
        );
        attributes.insert("issuer_did".to_string(), self.issuer.controller_did.clone());
        attributes.insert(
            "issuer_participant_id".to_string(),
            self.issuer.participant_id.to_string(),
        );
        attributes.insert("issuer_operator".to_string(), self.issuer.operator.clone());
        attributes.insert(
            "issuer_chain_role".to_string(),
            format!("{:?}", self.issuer.chain_role),
        );
        attributes.insert(
            "issuer_business_types".to_string(),
            self.issuer
                .business_types
                .iter()
                .map(|value| business_type_str(*value))
                .collect::<Vec<_>>()
                .join(","),
        );
        attributes.insert("valid_until".to_string(), self.valid_until.to_string());
        if let Some(subject) = self.subject {
            attributes.insert(
                "subject_kind".to_string(),
                subject_kind(subject).to_string(),
            );
            attributes.insert(
                "subject_value".to_string(),
                subject_value(subject).to_string(),
            );
            if let Some(domain) = subject_domain(subject) {
                attributes.insert("subject_domain".to_string(), domain.to_string());
            }
        }
        if let Some(service_id) = self.service_id {
            attributes.insert("service_id".to_string(), service_id.to_string());
        }
        if let Some(profile) = self.profile {
            attributes.insert("profile".to_string(), profile.to_string());
        }
        if let Some(subject_host) = self.subject_host {
            attributes.insert("subject_host".to_string(), subject_host.to_string());
        }
        if let Some(public_payload) = self.public_payload.and_then(Value::as_object) {
            for (key, value) in public_payload {
                if let Some(value) = value.as_str() {
                    attributes.insert(format!("public_payload.{key}"), value.to_string());
                }
            }
        }
        attributes
    }
}

/// Successful policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuancePolicyDecision {
    /// Optional absolute cap for the effective anchor validity end.
    pub max_valid_until: Option<u64>,
}

/// Fail-closed policy denial. The caller maps this to the transition error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuancePolicyDenial {
    /// HTTP status hint.
    pub status: u16,
    /// Stable error code.
    pub code: String,
    /// Human-readable reason.
    pub message: String,
    /// Optional structured details.
    pub details: Option<Value>,
}

fn denial(
    status: u16,
    code: impl Into<String>,
    message: impl Into<String>,
    details: Option<Value>,
) -> IssuancePolicyDenial {
    IssuancePolicyDenial {
        status,
        code: code.into(),
        message: message.into(),
        details,
    }
}

/// Extract the subject kind as a consistent string.
fn subject_kind(subject: &AnchorSubject) -> &'static str {
    match subject {
        AnchorSubject::Email(_) => "Email",
        AnchorSubject::Domain(_) => "Domain",
        AnchorSubject::Host(_) => "Host",
    }
}

fn subject_value(subject: &AnchorSubject) -> &str {
    match subject {
        AnchorSubject::Email(value) | AnchorSubject::Domain(value) | AnchorSubject::Host(value) => {
            value
        }
    }
}

/// Domain part of an Email or Domain subject (for Email: text after the last `@`).
#[must_use]
pub fn subject_domain(subject: &AnchorSubject) -> Option<&str> {
    match subject {
        AnchorSubject::Email(email) => email.rsplit_once('@').map(|(_, domain)| domain),
        AnchorSubject::Domain(domain) => Some(domain),
        AnchorSubject::Host(_) => None,
    }
}

fn email_local_and_domain(email: &str) -> Option<(&str, &str)> {
    let (local, domain) = email.rsplit_once('@')?;
    Some((local, domain))
}

fn email_binding_structural(subject: Option<&AnchorSubject>) -> Result<(), IssuancePolicyDenial> {
    let Some(AnchorSubject::Email(email)) = subject else {
        return Err(denial(
            400,
            "INVALID_ARGUMENT",
            "EmailBinding requires an Email subject",
            None,
        ));
    };
    if !email_local_and_domain(email)
        .is_some_and(|(local, domain)| !local.is_empty() && !domain.is_empty())
    {
        return Err(denial(
            400,
            "INVALID_ARGUMENT",
            "EmailBinding subject must have a non-empty local part and domain",
            Some(json!({"subject": {"kind": "Email", "value": email}})),
        ));
    }
    Ok(())
}

fn domain_control_authorized_domains(
    issuer: &ParticipantRecord,
    subject: Option<&AnchorSubject>,
) -> Result<(), IssuancePolicyDenial> {
    let Some(subject) = subject else {
        return Err(denial(
            400,
            "INVALID_ARGUMENT",
            "DomainControl requires a Domain subject",
            None,
        ));
    };
    let Some(domain) = subject_domain(subject).filter(|domain| !domain.is_empty()) else {
        return Err(denial(
            400,
            "INVALID_ARGUMENT",
            "DomainControl subject has no domain",
            None,
        ));
    };
    if issuer
        .authorized_domains
        .iter()
        .all(|authorized| !authorized.eq_ignore_ascii_case(domain))
    {
        return Err(denial(
            403,
            "DOMAIN_NOT_AUTHORIZED",
            format!("domain {domain} is not authorized for issuer"),
            Some(json!({
                "domain": domain,
                "authorized_domains": issuer.authorized_domains,
            })),
        ));
    }
    Ok(())
}

fn evaluate_definition(
    definition: &IssuancePolicyDefinition,
    context: &IssuancePolicyContext<'_>,
) -> Result<IssuancePolicyDecision, IssuancePolicyDenial> {
    if definition.anchor_type != *context.anchor_type {
        return Err(denial(
            409,
            "ISSUANCE_POLICY_UNAVAILABLE",
            "active issuance policy definition is scoped to a different anchor type",
            Some(json!({
                "policy_id": definition.policy_id,
                "version": definition.version,
                "definition_anchor_type": definition.anchor_type,
                "requested_anchor_type": context.anchor_type,
            })),
        ));
    }
    match definition.rule {
        IssuancePolicyRule::EmailBindingStructural => {
            email_binding_structural(context.subject)?;
        }
        IssuancePolicyRule::DomainAuthorizedDomains => {
            domain_control_authorized_domains(context.issuer, context.subject)?;
        }
        IssuancePolicyRule::AllowAll => {}
        IssuancePolicyRule::DenyAll => {
            return Err(denial(
                403,
                "ISSUANCE_POLICY_DENIED",
                "issuance policy denies all anchors for this anchor type",
                Some(json!({"policy_id": definition.policy_id, "version": definition.version})),
            ));
        }
    }

    if !definition.required_issuer_roles.is_empty()
        && !definition
            .required_issuer_roles
            .contains(&context.issuer.chain_role)
    {
        return Err(denial(
            403,
            "ISSUANCE_POLICY_DENIED",
            "issuer participant role does not satisfy the active issuance policy",
            Some(json!({"policy_id": definition.policy_id, "version": definition.version})),
        ));
    }
    if !definition.required_issuer_business_types.is_empty()
        && !context.issuer.business_types.iter().any(|business| {
            definition
                .required_issuer_business_types
                .iter()
                .any(|required| required == business)
        })
    {
        return Err(denial(
            403,
            "ISSUANCE_POLICY_DENIED",
            "issuer participant business types do not satisfy the active issuance policy",
            Some(json!({"policy_id": definition.policy_id, "version": definition.version})),
        ));
    }
    if !definition.required_attributes.is_empty() {
        let attributes = context.attributes();
        for (key, expected) in &definition.required_attributes {
            if attributes.get(key) != Some(expected) {
                return Err(denial(
                    403,
                    "ISSUANCE_POLICY_DENIED",
                    "anchor attributes do not satisfy the active issuance policy",
                    Some(json!({
                        "policy_id": definition.policy_id,
                        "version": definition.version,
                        "attribute": key,
                        "expected": expected,
                        "actual": attributes.get(key),
                    })),
                ));
            }
        }
    }
    Ok(IssuancePolicyDecision {
        max_valid_until: definition.max_valid_until,
    })
}

/// Evaluate the active policy for `context.anchor_type`.
///
/// - No active binding for a non-built-in anchor type means "not policy
///   managed" (the structural/proof checks still apply).
/// - An enabled binding whose `(policy_id, version)` is missing, whose scope is
///   wrong, or whose anchor type is one of the built-in governed types is a
///   hard failure (fail closed).
/// - A disabled binding denies all issuance for that anchor type.
pub fn evaluate_issuance_policy(
    state: &IssuancePolicyState,
    context: &IssuancePolicyContext<'_>,
) -> Result<IssuancePolicyDecision, IssuancePolicyDenial> {
    let anchor_key = context.anchor_type.as_str();
    let Some(binding) = state.active.get(anchor_key) else {
        if matches!(
            context.anchor_type,
            AnchorType::EmailBinding | AnchorType::DomainControl
        ) {
            return Err(denial(
                409,
                "ISSUANCE_POLICY_UNAVAILABLE",
                "no active issuance policy exists for this governed anchor type",
                Some(json!({"anchor_type": context.anchor_type})),
            ));
        }
        return Ok(IssuancePolicyDecision {
            max_valid_until: None,
        });
    };
    if !binding.enabled {
        return Err(denial(
            403,
            "ISSUANCE_POLICY_DISABLED",
            "the issuance policy for this anchor type is disabled",
            Some(
                json!({"anchor_type": context.anchor_type, "policy_id": binding.policy_id, "version": binding.version}),
            ),
        ));
    }
    let Some(definition) = state.definition(&binding.policy_id, binding.version) else {
        return Err(denial(
            409,
            "ISSUANCE_POLICY_UNAVAILABLE",
            "the active issuance policy reference has no definition",
            Some(
                json!({"anchor_type": context.anchor_type, "policy_id": binding.policy_id, "version": binding.version}),
            ),
        ));
    };
    evaluate_definition(definition, context)
}

/// Validate a persisted policy state loaded from a snapshot.
pub fn validate_issuance_policy_state(state: &IssuancePolicyState) -> Result<(), String> {
    for (key, definition) in &state.definitions {
        let expected = issuance_policy_definition_key(&definition.policy_id, definition.version);
        if *key != expected {
            return Err(format!(
                "issuance policy map key {key} does not match definition key {expected}"
            ));
        }
        validate_issuance_policy_definition(definition)?;
    }
    for (anchor_type, binding) in &state.active {
        let Some(definition) = state.definition(&binding.policy_id, binding.version) else {
            return Err(format!(
                "active issuance policy for {anchor_type} references missing {}@{}",
                binding.policy_id, binding.version
            ));
        };
        if definition.anchor_type.as_str() != anchor_type {
            return Err(format!(
                "active issuance policy for {anchor_type} references definition scoped to {}",
                definition.anchor_type.as_str()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn issuer(domains: &[&str]) -> ParticipantRecord {
        ParticipantRecord {
            participant_id: 7,
            controller_did: "did:web:issuer.example.com".into(),
            operator: "5issuer".into(),
            chain_role: ChainRole::Issuer,
            business_types: Vec::new(),
            authorized_domains: domains.iter().map(|value| (*value).to_string()).collect(),
            active: true,
        }
    }

    fn context<'a>(
        anchor_type: &'a AnchorType,
        issuer: &'a ParticipantRecord,
        subject: &'a AnchorSubject,
    ) -> IssuancePolicyContext<'a> {
        IssuancePolicyContext {
            anchor_type,
            issuer,
            subject: Some(subject),
            service_id: None,
            valid_until: 0,
            profile: None,
            subject_host: None,
            public_payload: None,
        }
    }

    #[test]
    fn email_binding_v1_is_structural_only_and_ignores_authorized_domains() {
        let state = IssuancePolicyState::default();
        let issuer = issuer(&["issuer.example.com"]);
        let anchor_type = AnchorType::EmailBinding;
        let subject = AnchorSubject::Email("alice@qq.com".into());
        let decision =
            evaluate_issuance_policy(&state, &context(&anchor_type, &issuer, &subject)).unwrap();
        assert_eq!(decision.max_valid_until, None);
    }

    #[test]
    fn email_binding_v1_still_requires_non_empty_local_and_domain() {
        let state = IssuancePolicyState::default();
        let issuer = issuer(&[]);
        let anchor_type = AnchorType::EmailBinding;
        for email in ["@qq.com", "alice@", "no-at-sign"] {
            let subject = AnchorSubject::Email(email.into());
            assert!(
                evaluate_issuance_policy(&state, &context(&anchor_type, &issuer, &subject))
                    .is_err()
            );
        }
    }

    #[test]
    fn domain_control_v1_still_checks_authorized_domains() {
        let state = IssuancePolicyState::default();
        let issuer = issuer(&["issuer.example.com"]);
        let anchor_type = AnchorType::DomainControl;
        let denied = AnchorSubject::Domain("other.example.com".into());
        let error =
            evaluate_issuance_policy(&state, &context(&anchor_type, &issuer, &denied)).unwrap_err();
        assert_eq!(error.code, "DOMAIN_NOT_AUTHORIZED");
        let allowed = AnchorSubject::Domain("issuer.example.com".into());
        assert!(
            evaluate_issuance_policy(&state, &context(&anchor_type, &issuer, &allowed)).is_ok()
        );
    }

    #[test]
    fn disabled_binding_and_unknown_definition_fail_closed() {
        let mut state = IssuancePolicyState::default();
        state.active.get_mut("EmailBinding").unwrap().enabled = false;
        let issuer = issuer(&[]);
        let anchor_type = AnchorType::EmailBinding;
        let subject = AnchorSubject::Email("alice@qq.com".into());
        assert_eq!(
            evaluate_issuance_policy(&state, &context(&anchor_type, &issuer, &subject))
                .unwrap_err()
                .code,
            "ISSUANCE_POLICY_DISABLED"
        );
        let mut state = IssuancePolicyState::default();
        state.active.get_mut("EmailBinding").unwrap().version = 999;
        assert_eq!(
            evaluate_issuance_policy(&state, &context(&anchor_type, &issuer, &subject))
                .unwrap_err()
                .code,
            "ISSUANCE_POLICY_UNAVAILABLE"
        );
    }

    #[test]
    fn legacy_state_snapshot_without_policy_field_uses_builtin_v1() {
        let legacy = serde_json::to_value(crate::state::State::default()).unwrap();
        assert!(legacy.get("issuance_policies").is_none());
        let restored: crate::state::State = serde_json::from_value(legacy).unwrap();
        assert!(restored.issuance_policies.is_none());
        assert_eq!(restored.hash(), crate::state::State::default().hash());
        let policies = restored.issuance_policy_state();
        assert_eq!(
            policies.active["EmailBinding"].policy_id,
            EMAIL_BINDING_STRUCTURAL_POLICY_ID
        );
        assert!(policies.active["EmailBinding"].enabled);
    }

    #[test]
    fn issuer_role_business_type_and_attribute_filters_are_evaluated() {
        let mut state = IssuancePolicyState::default();
        let key = issuance_policy_definition_key(EMAIL_BINDING_STRUCTURAL_POLICY_ID, 1);
        let mut definition = state
            .definition(EMAIL_BINDING_STRUCTURAL_POLICY_ID, 1)
            .unwrap()
            .clone();
        definition.required_issuer_roles = vec![ChainRole::Verifier];
        state.definitions.insert(key, definition.clone());
        let issuer = issuer(&[]);
        let anchor_type = AnchorType::EmailBinding;
        let subject = AnchorSubject::Email("alice@qq.com".into());
        assert_eq!(
            evaluate_issuance_policy(&state, &context(&anchor_type, &issuer, &subject))
                .unwrap_err()
                .code,
            "ISSUANCE_POLICY_DENIED"
        );

        definition.required_issuer_roles = vec![ChainRole::Issuer];
        definition.required_issuer_business_types = vec![BusinessType::Warrant];
        definition
            .required_attributes
            .insert("subject_domain".to_string(), "qq.com".to_string());
        state.definitions.insert(
            issuance_policy_definition_key(EMAIL_BINDING_STRUCTURAL_POLICY_ID, 1),
            definition,
        );
        let mut issuer_with_business = issuer;
        issuer_with_business.business_types = vec![BusinessType::Warrant];
        assert!(
            evaluate_issuance_policy(
                &state,
                &context(&anchor_type, &issuer_with_business, &subject)
            )
            .is_ok()
        );
        let other_subject = AnchorSubject::Email("alice@example.com".into());
        assert_eq!(
            evaluate_issuance_policy(
                &state,
                &context(&anchor_type, &issuer_with_business, &other_subject)
            )
            .unwrap_err()
            .code,
            "ISSUANCE_POLICY_DENIED"
        );
    }

    #[test]
    fn max_valid_until_is_part_of_the_decision() {
        let mut state = IssuancePolicyState::default();
        let key = issuance_policy_definition_key(EMAIL_BINDING_STRUCTURAL_POLICY_ID, 2);
        let mut definition = state
            .definition(
                EMAIL_BINDING_STRUCTURAL_POLICY_ID,
                DEFAULT_ISSUANCE_POLICY_VERSION,
            )
            .unwrap()
            .clone();
        definition.version = 2;
        definition.max_valid_until = Some(1_800_000_000);
        validate_issuance_policy_definition(&definition).unwrap();
        state.definitions.insert(key, definition);
        let binding = state.active.get_mut("EmailBinding").unwrap();
        binding.version = 2;
        let issuer = issuer(&[]);
        let anchor_type = AnchorType::EmailBinding;
        let subject = AnchorSubject::Email("alice@qq.com".into());
        assert_eq!(
            evaluate_issuance_policy(&state, &context(&anchor_type, &issuer, &subject))
                .unwrap()
                .max_valid_until,
            Some(1_800_000_000)
        );
    }
}
