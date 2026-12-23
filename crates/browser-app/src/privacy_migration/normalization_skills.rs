//! 4-channel document normalization, lifecycle hook bus accessors, and `SKILL.md` registry
//! loading for [`BrowserApp`].

#[cfg(feature = "desktop-profiles")]
use std::path::Path;

use browser_core::{
    CoreError, InMemoryHookBus, InMemorySkillRegistry, LifecycleEvent, LifecycleHook,
    SkillManifest, SkillRegistry, TrustLevel,
};
use file_normalizer::{
    ChannelSelection, NormalizationInput, NormalizedBundle, ProjectedNormalizedBundle,
};

use crate::BrowserApp;

impl BrowserApp {
    /// Normalizes a document through the unified `file-normalizer`
    /// [`file_normalizer::UniversalNormalizer`] configured inside
    /// [`agent_mcp::SharedStateOrchestrator`] and emits [`LifecycleEvent::On4ChannelNormalized`]
    /// on the lifecycle hook bus.
    pub fn normalize_document(
        &self,
        input: &NormalizationInput,
    ) -> Result<NormalizedBundle, file_normalizer::NormalizerError> {
        let bundle = self.orchestrator.normalizer().normalize(input)?;
        let _ = self
            .orchestrator
            .hook_bus()
            .dispatch(&LifecycleEvent::On4ChannelNormalized {
                source_uri: bundle.raw.source_uri.clone(),
                mime_type: bundle.raw.mime_type.clone(),
                markdown_len: bundle.markdown.len(),
                code_block_count: bundle.code_blocks.len(),
            });
        Ok(bundle)
    }

    /// Normalizes a document into a compact [`ProjectedNormalizedBundle`] using `selection`
    /// through the unified `file-normalizer` [`file_normalizer::UniversalNormalizer`] configured
    /// inside [`agent_mcp::SharedStateOrchestrator`] and emits
    /// [`LifecycleEvent::On4ChannelNormalized`] on the lifecycle hook bus.
    pub fn normalize_document_projected(
        &self,
        input: &NormalizationInput,
        selection: ChannelSelection,
    ) -> Result<ProjectedNormalizedBundle, file_normalizer::NormalizerError> {
        let bundle = self
            .orchestrator
            .normalizer()
            .normalize_projected(input, selection)?;
        let source_uri = bundle
            .raw
            .as_ref()
            .map_or_else(|| bundle.provenance.clone(), |raw| raw.source_uri.clone());
        let mime_type = bundle
            .raw
            .as_ref()
            .map_or_else(|| input.mime_type.clone(), |raw| raw.mime_type.clone());
        let _ = self
            .orchestrator
            .hook_bus()
            .dispatch(&LifecycleEvent::On4ChannelNormalized {
                source_uri,
                mime_type,
                markdown_len: bundle.markdown.as_ref().map_or(0, String::len),
                code_block_count: bundle.code_blocks.as_ref().map_or(0, Vec::len),
            });
        Ok(bundle)
    }

    /// Returns a shared reference to the lifecycle hook bus.
    #[must_use]
    pub const fn hook_bus(&self) -> &InMemoryHookBus {
        self.orchestrator.hook_bus()
    }

    /// Returns a mutable reference to the lifecycle hook bus.
    pub fn hook_bus_mut(&mut self) -> &mut InMemoryHookBus {
        self.orchestrator.hook_bus_mut()
    }

    /// Registers a [`LifecycleHook`] on the browser's lifecycle hook bus.
    pub fn register_hook<H: LifecycleHook + 'static>(&mut self, hook: H) {
        self.orchestrator.register_hook(hook);
    }

    /// Returns a shared reference to the `SKILL.md` registry.
    #[must_use]
    pub const fn skill_registry(&self) -> &InMemorySkillRegistry {
        self.orchestrator.skill_registry()
    }

    /// Returns a mutable reference to the `SKILL.md` registry.
    pub fn skill_registry_mut(&mut self) -> &mut InMemorySkillRegistry {
        self.orchestrator.skill_registry_mut()
    }

    /// Parses and registers a UTF-8 `SKILL.md` workflow in the in-memory skill registry.
    pub fn register_skill_markdown(
        &mut self,
        markdown: &str,
        trust: TrustLevel,
    ) -> Result<SkillManifest, CoreError> {
        self.orchestrator
            .skill_registry_mut()
            .register_markdown(markdown, trust)
    }

    /// Scans a desktop filesystem directory for `SKILL.md` or `*.md` skill definitions
    /// and registers them with [`TrustLevel::UserDirect`] provenance.
    ///
    /// Gated behind the `desktop-profiles` feature so Android and iOS builds stay
    /// free of desktop filesystem assumptions.
    #[cfg(feature = "desktop-profiles")]
    pub fn load_skills_from_directory(&mut self, dir: &Path) -> Result<usize, CoreError> {
        load_skills_from_dir_into(
            self.orchestrator.skill_registry_mut(),
            dir,
            TrustLevel::UserDirect,
        )
    }
}

#[cfg(feature = "desktop-profiles")]
pub(crate) fn load_skills_from_dir_into(
    registry: &mut InMemorySkillRegistry,
    dir: &Path,
    trust: TrustLevel,
) -> Result<usize, CoreError> {
    let entries = std::fs::read_dir(dir).map_err(|err| {
        CoreError::ConfigError(format!(
            "failed to read skill directory `{}`: {err}",
            dir.display()
        ))
    })?;

    let mut paths = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to inspect entry in `{}`: {err}",
                dir.display()
            ))
        })?;
        let path = entry.path();
        if path.is_file() {
            let is_skill_file = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| name.eq_ignore_ascii_case("SKILL.md") || name.ends_with(".md"));
            if is_skill_file {
                paths.push(path);
            }
        } else if path.is_dir() {
            let nested = path.join("SKILL.md");
            if nested.is_file() {
                paths.push(nested);
            }
        }
    }
    paths.sort();

    let mut loaded = 0usize;
    for path in paths {
        let content = std::fs::read_to_string(&path).map_err(|err| {
            CoreError::ConfigError(format!(
                "failed to read skill file `{}`: {err}",
                path.display()
            ))
        })?;
        registry.register_markdown(&content, trust)?;
        loaded += 1;
    }
    Ok(loaded)
}
