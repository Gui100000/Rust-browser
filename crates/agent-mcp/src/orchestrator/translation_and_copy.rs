use web_engine::WebEngineBackend;

use crate::async_orchestrator::shared_wrappers::impl_translation_and_copy_wrappers;

use super::SharedStateOrchestrator;

impl_translation_and_copy_wrappers! {
    impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
        contains_tab: |this, tab_id| this.tabs.contains_key(&tab_id),
        active_tab: |this| Some(this.active_tab_id),
        exact_copy_agent_id: "shared-state-orchestrator",
    }
}
