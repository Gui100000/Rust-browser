//! Segmented Action Log viewer, error-analysis badge, and JSON/NDJSON export/import UI models.

mod commands;
mod filtering;
mod model;
#[cfg(test)]
mod tests;

pub use self::commands::ActionLogCommand;
pub use self::model::ActionLogViewerModel;
