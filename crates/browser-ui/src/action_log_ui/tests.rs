use std::collections::BTreeSet;

use browser_core::{
    ActionActorSegment, ActionLogFileFormat, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
    BrowserActionLogStore, ImportMode,
};
use serde::Deserialize;

use super::{ActionLogCommand, ActionLogViewerModel};

#[test]
fn action_log_viewer_segments_filters_analyzes_and_builds_commands() {
    let store = BrowserActionLogStore::new();
    let e1 = store.record(BrowserActionLogEntry::new(
        ActionActorSegment::Human,
        "navigate",
        "Opened https://rust-lang.org",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    ));
    let e2 = store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "form.submit",
            "Blocked by taint firewall",
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
        )
        .with_error_code("TAINT_DENIED"),
    );
    let e3 = store.record(BrowserActionLogEntry::new(
        ActionActorSegment::NonAgenticLlm,
        "summarize",
        "Generated page summary",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    ));

    let mut viewer = ActionLogViewerModel::default();
    viewer.sync_entries(store.snapshot());

    assert_eq!(viewer.segment_count(ActionActorSegment::Human), 1);
    assert_eq!(viewer.segment_count(ActionActorSegment::AiAgent), 1);
    assert_eq!(viewer.segment_count(ActionActorSegment::NonAgenticLlm), 1);
    assert_eq!(viewer.visible_entries().len(), 3);
    assert!(!viewer.findings().is_empty());
    assert!(viewer.error_analysis_badge().contains("denial"));

    // Toggle Human and NonAgenticLlm off -> only AiAgent remains visible.
    assert!(!viewer.toggle_segment(ActionActorSegment::Human));
    assert!(!viewer.toggle_segment(ActionActorSegment::NonAgenticLlm));
    assert_eq!(viewer.visible_entries().len(), 1);
    assert_eq!(viewer.visible_entries()[0].entry_id, e2.entry_id);

    // Partial delete selection & export/import commands.
    viewer.toggle_select_entry(e1.entry_id);
    viewer.toggle_select_entry(e3.entry_id);
    assert_eq!(
        viewer.delete_selected_command(),
        Some(ActionLogCommand::DeleteEntries {
            entry_ids: vec![e1.entry_id, e3.entry_id]
        })
    );
    assert_eq!(
        viewer.export_command(ActionLogFileFormat::Ndjson),
        ActionLogCommand::Export {
            format: ActionLogFileFormat::Ndjson,
            filter: viewer.active_filter(),
        }
    );
    assert_eq!(
        viewer.import_command(ActionLogFileFormat::Json, "{}", ImportMode::Append),
        ActionLogCommand::Import {
            format: ActionLogFileFormat::Json,
            payload: "{}".to_owned(),
            mode: ImportMode::Append,
        }
    );
    assert_eq!(viewer.clear_all_command(), ActionLogCommand::ClearAll);
}

#[test]
fn revision_gated_sync_export_revision_serde_compat_and_selection_pruning() {
    let store = BrowserActionLogStore::new();
    let e1 = store.record(BrowserActionLogEntry::new(
        ActionActorSegment::Human,
        "navigate",
        "Opened page 1",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    ));
    let e2 = store.record(BrowserActionLogEntry::new(
        ActionActorSegment::AiAgent,
        "click",
        "Clicked button",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    ));

    let mut viewer = ActionLogViewerModel::default();
    assert_eq!(viewer.synced_revision(), 0);
    assert_eq!(viewer.export_revision(), 0);

    // Initial revision-gated sync populates entries and analysis_report.
    let (rev, entries) = store
        .snapshot_if_changed(viewer.synced_revision())
        .expect("initial snapshot");
    viewer.sync_entries_with_revision(rev, entries);
    assert_eq!(viewer.synced_revision(), rev);
    assert_eq!(viewer.entries.len(), 2);
    assert!(viewer.analysis_report.is_some());

    // Calling sync_entries_with_revision with the same revision skips replacing entries.
    viewer.sync_entries_with_revision(rev, Vec::new());
    assert_eq!(
        viewer.entries.len(),
        2,
        "unchanged revision with existing analysis_report must skip work"
    );

    // Selection pruning retains existing IDs and drops removed IDs in O(N + S).
    viewer.toggle_select_entry(e2.entry_id);
    viewer.toggle_select_entry(e1.entry_id);
    assert_eq!(
        viewer.selected_entry_ids,
        BTreeSet::from([e1.entry_id, e2.entry_id])
    );
    assert_eq!(
        viewer.delete_selected_command(),
        Some(ActionLogCommand::DeleteEntries {
            entry_ids: vec![e1.entry_id, e2.entry_id],
        }),
        "selected entry IDs must emit in deterministic ascending order"
    );
    store.delete_by_ids(&[e1.entry_id]);
    let (rev2, entries2) = store
        .snapshot_if_changed(viewer.synced_revision())
        .expect("post-delete snapshot");
    viewer.sync_entries_with_revision(rev2, entries2);
    assert_eq!(viewer.selected_entry_ids, BTreeSet::from([e2.entry_id]));

    // Export revision increments on record_export / clear_last_export and syncs via sync_export_from.
    let mut dst = ActionLogViewerModel::default();
    viewer.clear_last_export();
    assert_eq!(
        viewer.export_revision(),
        0,
        "no-op clear must not bump revision"
    );
    viewer.record_export(ActionLogFileFormat::Json, "{\"entries\":[]}");
    assert_eq!(viewer.export_revision(), 1);
    dst.sync_export_from(&viewer);
    assert_eq!(dst.export_revision(), 1);
    assert_eq!(dst.last_export_format, Some(ActionLogFileFormat::Json));
    assert_eq!(dst.last_export_payload.as_deref(), Some("{\"entries\":[]}"));

    viewer.clear_last_export();
    assert_eq!(viewer.export_revision(), 2);
    dst.sync_export_from(&viewer);
    assert_eq!(dst.export_revision(), 2);
    assert!(dst.last_export_payload.is_none());
    assert!(dst.last_export_format.is_none());

    // Backward-compatible deserialization when revision fields are absent.
    struct LegacyMapAccess(u8);
    impl<'de> serde::de::MapAccess<'de> for LegacyMapAccess {
        type Error = serde::de::value::Error;

        fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
        where
            K: serde::de::DeserializeSeed<'de>,
        {
            let key = match self.0 {
                0 => "entries",
                1 => "show_human",
                2 => "show_ai_agent",
                3 => "show_non_agentic_llm",
                4 => "selected_entry_ids",
                _ => return Ok(None),
            };
            self.0 += 1;
            seed.deserialize(serde::de::value::StrDeserializer::new(key))
                .map(Some)
        }

        fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
        where
            V: serde::de::DeserializeSeed<'de>,
        {
            match self.0 {
                1 => seed.deserialize(serde::de::value::SeqDeserializer::new(std::iter::empty::<
                    serde::de::value::BoolDeserializer<Self::Error>,
                >())),
                2..=4 => seed.deserialize(serde::de::value::BoolDeserializer::new(true)),
                5 => seed.deserialize(serde::de::value::SeqDeserializer::new(
                    [9_u64, 3_u64, 9_u64, 1_u64]
                        .into_iter()
                        .map(serde::de::value::U64Deserializer::new),
                )),
                _ => unreachable!(),
            }
        }
    }
    let deserialized = ActionLogViewerModel::deserialize(
        serde::de::value::MapAccessDeserializer::new(LegacyMapAccess(0)),
    )
    .expect("legacy serialized model without revision fields must deserialize cleanly");
    assert_eq!(deserialized.synced_revision(), 0);
    assert_eq!(deserialized.export_revision(), 0);
    assert_eq!(
        deserialized.selected_entry_ids,
        BTreeSet::from([1_u64, 3_u64, 9_u64]),
        "sequence-encoded selected_entry_ids must deserialize into deduplicated ascending BTreeSet"
    );
    assert_eq!(deserialized.last_export_status(), None);
}

#[test]
fn severity_and_outcome_toggles_and_export_status_sync_work() {
    let store = BrowserActionLogStore::new();
    let e1 = store.record(BrowserActionLogEntry::new(
        ActionActorSegment::Human,
        "navigate",
        "Loaded home page",
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    ));
    let e2 = store.record(
        BrowserActionLogEntry::new(
            ActionActorSegment::AiAgent,
            "form.submit",
            "Denied by policy",
            ActionSeverity::Blocked,
            ActionOutcome::DeniedByPolicy,
        )
        .with_error_code("TAINT_DENIED"),
    );
    let e3 = store.record(BrowserActionLogEntry::new(
        ActionActorSegment::AiAgent,
        "click",
        "Element missing",
        ActionSeverity::Error,
        ActionOutcome::Failed,
    ));

    let mut viewer = ActionLogViewerModel::default();
    viewer.sync_entries(store.snapshot());
    assert_eq!(viewer.visible_entries().len(), 3);

    // Toggle severity filters on and off.
    assert!(!viewer.is_severity_selected(ActionSeverity::Blocked));
    assert!(viewer.toggle_severity(ActionSeverity::Blocked));
    assert!(viewer.is_severity_selected(ActionSeverity::Blocked));
    assert_eq!(viewer.visible_entries().len(), 1);
    assert_eq!(viewer.visible_entries()[0].entry_id, e2.entry_id);

    assert!(viewer.toggle_severity(ActionSeverity::Error));
    assert_eq!(viewer.visible_entries().len(), 2);
    assert!(!viewer.toggle_severity(ActionSeverity::Blocked));
    assert!(!viewer.is_severity_selected(ActionSeverity::Blocked));
    assert_eq!(viewer.visible_entries().len(), 1);
    assert_eq!(viewer.visible_entries()[0].entry_id, e3.entry_id);
    assert!(!viewer.toggle_severity(ActionSeverity::Error));
    assert_eq!(viewer.visible_entries().len(), 3);

    // Toggle outcome filters on and off.
    assert!(!viewer.is_outcome_selected(ActionOutcome::Succeeded));
    assert!(viewer.toggle_outcome(ActionOutcome::Succeeded));
    assert!(viewer.is_outcome_selected(ActionOutcome::Succeeded));
    assert_eq!(viewer.visible_entries().len(), 1);
    assert_eq!(viewer.visible_entries()[0].entry_id, e1.entry_id);
    assert!(!viewer.toggle_outcome(ActionOutcome::Succeeded));
    assert_eq!(viewer.visible_entries().len(), 3);

    // last_export_status getter/setter, sync_export_from, and clear_last_export reset.
    let mut dst = ActionLogViewerModel::default();
    viewer.record_export(ActionLogFileFormat::Json, "{\"entries\":[]}");
    let rev_after_record = viewer.export_revision();
    viewer.set_last_export_status(Some("Saved export to /tmp/log.json".to_owned()));
    assert_eq!(
        viewer.last_export_status(),
        Some("Saved export to /tmp/log.json")
    );
    assert_eq!(viewer.export_revision(), rev_after_record + 1);

    dst.sync_export_from(&viewer);
    assert_eq!(
        dst.last_export_status(),
        Some("Saved export to /tmp/log.json")
    );

    viewer.clear_last_export();
    assert_eq!(viewer.last_export_status(), None);
    assert!(viewer.last_export_payload.is_none());
    assert!(viewer.last_export_format.is_none());
    dst.sync_export_from(&viewer);
    assert_eq!(dst.last_export_status(), None);
    assert!(dst.last_export_payload.is_none());
}
