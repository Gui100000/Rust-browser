use web_engine::WebEngineFactory;

use super::AsyncSharedStateOrchestrator;
use super::shared_wrappers::impl_media_and_metadata_wrappers;

impl_media_and_metadata_wrappers! {
    impl<F: WebEngineFactory> AsyncSharedStateOrchestrator<F> {
        device_form_factor: |this| this.read_core().device_form_factor,
        active_tab: |this| this.active_tab_id(),
    }
}
