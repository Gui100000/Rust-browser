use web_engine::WebEngineFactory;

use super::AsyncSharedStateOrchestrator;
use super::shared_wrappers::impl_tab_context_wrappers;

impl_tab_context_wrappers! {
    impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
        contains_tab: |this, tab_id| this.read_registry().tabs.contains_key(&tab_id),
        active_tab: |this| this.active_tab_id(),
    }
}
