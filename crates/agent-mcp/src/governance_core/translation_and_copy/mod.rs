//! Per-tab AI agent translation overrides and exact-copy artifact governance.

mod exact_copy;
mod exact_copy_args;
mod translation_override;

pub(crate) use exact_copy::{execute_exact_copy_text, prepare_exact_copy_document_inner};
pub(crate) use translation_override::{
    agent_translation_override_inner, clear_agent_translation_override_inner,
    execute_get_agent_translation_override, execute_set_agent_translation_override,
    set_agent_translation_override_inner,
};
