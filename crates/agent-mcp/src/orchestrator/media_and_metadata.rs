use web_engine::WebEngineBackend;

use crate::async_orchestrator::shared_wrappers::impl_media_and_metadata_wrappers;

use super::SharedStateOrchestrator;

impl_media_and_metadata_wrappers! {
    impl<E: WebEngineBackend> SharedStateOrchestrator<E> {
        device_form_factor: |this| this.core.device_form_factor,
        active_tab: |this| Some(this.active_tab_id),
    }
}
