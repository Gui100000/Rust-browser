//! Viewport geometry, orientation, touch/pointer input, RGBA rasterization, and overlay dismissal
//! C-ABI entrypoints.

mod geometry;
mod input;
mod render;

#[cfg(test)]
mod tests;

pub use geometry::{
    browser_app_handle_viewport_resize, browser_app_scroll_viewport, browser_app_set_viewport_zoom,
    browser_app_update_viewport_geometry_json,
};
pub use input::{
    browser_app_dismiss_overlay, browser_app_dispatch_pointer_click,
    browser_app_dispatch_touch_swipe, browser_app_dispatch_touch_tap,
    browser_app_dispatch_viewport_text_input,
};
pub use render::{browser_app_bytes_free, browser_app_render_viewport_rgba};
