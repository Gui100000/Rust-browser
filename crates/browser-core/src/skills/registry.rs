use std::collections::BTreeMap;

use crate::error::CoreError;
use crate::taint::{
    ActionSensitivity, DefaultTaintFirewall, TaintDecision, TaintFirewall, TrustLevel,
};

use super::manifest::{SkillAudienceProfile, SkillManifest};
use super::parser::parse_skill_markdown_with_trust;

/// Portable skill registry interface for discovering and retrieving `SKILL.md` workflows.
pub trait SkillRegistry: Send + Sync {
    /// Parses and registers a `SKILL.md` document with the given [`TrustLevel`].
    fn register_markdown(
        &mut self,
        markdown: &str,
        trust: TrustLevel,
    ) -> Result<SkillManifest, CoreError>;

    /// Registers a pre-parsed [`SkillManifest`], enforcing taint and trust boundaries.
    fn register(&mut self, manifest: SkillManifest) -> Result<(), CoreError>;

    /// Retrieves a registered skill by unique name.
    fn get(&self, name: &str) -> Option<&SkillManifest>;

    /// Lists all registered skills in deterministic name-sorted order.
    fn list(&self) -> Vec<&SkillManifest>;

    /// Lists all registered skills matching the requested [`SkillAudienceProfile`]
    /// in deterministic name-sorted order.
    fn skills_for_profile(&self, profile: SkillAudienceProfile) -> Vec<&SkillManifest> {
        self.list()
            .into_iter()
            .filter(|manifest| manifest.matches_profile(profile))
            .collect()
    }

    /// Registers all built-in `"Modern Web Guidance"` `SKILL.md` profiles through the
    /// standard validation path without overwriting any pre-existing user or system
    /// overrides.
    fn register_builtin_modern_web_guidance(&mut self) -> Result<Vec<SkillManifest>, CoreError> {
        crate::builtin_skills::register_builtin_modern_web_guidance(self)
    }

    /// Removes a skill by name, returning it if it existed.
    fn remove(&mut self, name: &str) -> Option<SkillManifest>;

    /// Returns the number of registered skills.
    fn len(&self) -> usize;

    /// Returns `true` if no skills are registered.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// In-memory `SKILL.md` registry portable across Desktop, Android, and iOS targets.
///
/// Enforces [`DefaultTaintFirewall`] so `UntrustedWebContent` can never register or
/// override `TrustedSystem` or `UserDirect` skill definitions.
///
/// # Examples
///
/// ```
/// use browser_core::{CoreError, InMemorySkillRegistry, SkillRegistry, TrustLevel};
///
/// let mut registry = InMemorySkillRegistry::new();
/// let doc = "---\nname: checkout-guard\ndescription: Confirm totals before paying\n---\nVerify cart.";
///
/// let manifest = registry
///     .register_markdown(doc, TrustLevel::TrustedSystem)
///     .expect("trusted skill registers");
/// assert_eq!(manifest.name, "checkout-guard");
/// assert_eq!(registry.len(), 1);
///
/// let untrusted = registry.register_markdown(doc, TrustLevel::UntrustedWebContent);
/// assert!(matches!(untrusted, Err(CoreError::TaintBlocked(_))));
/// ```
#[derive(Debug, Clone, Default)]
pub struct InMemorySkillRegistry {
    skills: BTreeMap<String, SkillManifest>,
    taint_firewall: DefaultTaintFirewall,
}

impl InMemorySkillRegistry {
    /// Creates an empty [`InMemorySkillRegistry`] with a strict [`DefaultTaintFirewall`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            skills: BTreeMap::new(),
            taint_firewall: DefaultTaintFirewall::default(),
        }
    }

    /// Creates an [`InMemorySkillRegistry`] pre-populated with all three built-in
    /// `"Modern Web Guidance"` `SKILL.md` profiles (`Human`, `AiAgent`, `NonAgenticLlm`).
    ///
    /// Built-in profiles are parsed and validated through [`SkillRegistry::register_markdown`]
    /// with [`TrustLevel::UserDirect`] provenance so local user overrides succeed without
    /// panicking while lower-trust overrides remain blocked by [`DefaultTaintFirewall`].
    ///
    /// # Errors
    /// Returns [`CoreError`] if any built-in `SKILL.md` fails standard frontmatter parsing
    /// or taint validation.
    pub fn with_builtin_modern_web_guidance() -> Result<Self, CoreError> {
        let mut registry = Self::new();
        registry.register_builtin_modern_web_guidance()?;
        Ok(registry)
    }
}

impl SkillRegistry for InMemorySkillRegistry {
    fn register_markdown(
        &mut self,
        markdown: &str,
        trust: TrustLevel,
    ) -> Result<SkillManifest, CoreError> {
        let manifest = parse_skill_markdown_with_trust(markdown, trust)?;
        self.register(manifest.clone())?;
        Ok(manifest)
    }

    fn register(&mut self, manifest: SkillManifest) -> Result<(), CoreError> {
        // Untrusted web content is never allowed to inject executable skill workflows.
        if let TaintDecision::Deny { reason } = self
            .taint_firewall
            .evaluate(manifest.trust, ActionSensitivity::PaymentOrDestructive)
        {
            return Err(CoreError::TaintBlocked(format!(
                "cannot register skill `{}` from {:?}: {reason}",
                manifest.name, manifest.trust
            )));
        }

        // Prevent lower-trust sources from overriding TrustedSystem or UserDirect skills.
        if let Some(existing) = self.skills.get(&manifest.name)
            && manifest.trust < existing.trust
        {
            return Err(CoreError::TaintBlocked(format!(
                "cannot override {:?} skill `{}` with lower-trust {:?}",
                existing.trust, manifest.name, manifest.trust
            )));
        }

        self.skills.insert(manifest.name.clone(), manifest);
        Ok(())
    }

    fn get(&self, name: &str) -> Option<&SkillManifest> {
        self.skills.get(name)
    }

    fn list(&self) -> Vec<&SkillManifest> {
        self.skills.values().collect()
    }

    fn remove(&mut self, name: &str) -> Option<SkillManifest> {
        self.skills.remove(name)
    }

    fn len(&self) -> usize {
        self.skills.len()
    }
}
