//! End-to-end integration of Functional & Visual Site Description, Web Page Translation,
//! Bidirectional Format Conversion, and Granular Screenshot/Video Capture into [`BrowserApp`].

mod capture;
mod conversion;
mod site_description;
mod translation;

#[cfg(doc)]
use crate::BrowserApp;

pub use capture::{map_form_factor_to_capture_profile, map_ui_orientation_to_capture};
