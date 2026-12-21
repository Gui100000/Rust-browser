use web_engine::WebEngineBackend;

use crate::async_orchestrator::shared_wrappers::impl_tab_context_wrappers;

use super::SharedStateOrchestrator;

impl_tab_context_wrappers! {
    impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
        contains_tab: |this, tab_id| this.tabs.contains_key(&tab_id),
        active_tab: |this| Some(this.active_tab_id),
    }
}
