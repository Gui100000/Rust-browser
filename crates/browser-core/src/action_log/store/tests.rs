use super::{BrowserActionLogStore, ImportMode};
use crate::action_log::{
    ActionActorSegment, ActionLogFilter, ActionOutcome, ActionSeverity, BrowserActionLogEntry,
};

fn sample_entry(segment: ActionActorSegment, action: &str) -> BrowserActionLogEntry {
    BrowserActionLogEntry::new(
        segment,
        action,
        format!("Executed {action}"),
        ActionSeverity::Info,
        ActionOutcome::Succeeded,
    )
}

#[test]
fn revision_starts_at_zero_increments_on_mutations_and_ignores_noops() {
    let store = BrowserActionLogStore::with_capacity(16);
    assert_eq!(store.revision(), 0);
    assert!(store.snapshot_if_changed(0).is_none());

    // No-op mutations on empty store must not increment revision.
    assert_eq!(store.delete_by_ids(&[]), 0);
    assert_eq!(store.delete_by_ids(&[999]), 0);
    assert_eq!(store.delete_by_filter(&ActionLogFilter::all()), 0);
    assert_eq!(store.clear_all(), 0);
    assert_eq!(store.revision(), 0);

    // record and record_discard strictly increment revision.
    let e1 = store.record(sample_entry(ActionActorSegment::Human, "navigate"));
    assert_eq!(store.revision(), 1);
    store.record_discard(sample_entry(ActionActorSegment::AiAgent, "click"));
    assert_eq!(store.revision(), 2);

    let (rev, entries) = store
        .snapshot_if_changed(0)
        .expect("revision 2 differs from 0");
    assert_eq!(rev, 2);
    assert_eq!(entries.len(), 2);
    assert!(store.snapshot_if_changed(2).is_none());

    // Non-matching deletes do not increment revision.
    assert_eq!(store.delete_by_ids(&[999]), 0);
    assert_eq!(
        store.delete_by_filter(
            &ActionLogFilter::all().with_segment(ActionActorSegment::NonAgenticLlm)
        ),
        0
    );
    assert_eq!(store.revision(), 2);

    // Matching delete_by_ids increments revision.
    assert_eq!(store.delete_by_ids(&[e1.entry_id]), 1);
    assert_eq!(store.revision(), 3);

    // Matching delete_by_filter increments revision.
    assert_eq!(
        store.delete_by_filter(&ActionLogFilter::all().with_segment(ActionActorSegment::AiAgent)),
        1
    );
    assert_eq!(store.revision(), 4);

    // clear_all on empty store is a no-op; on non-empty store increments revision.
    assert_eq!(store.clear_all(), 0);
    assert_eq!(store.revision(), 4);
    store.record_discard(sample_entry(ActionActorSegment::Human, "reload"));
    assert_eq!(store.revision(), 5);
    assert_eq!(store.clear_all(), 1);
    assert_eq!(store.revision(), 6);

    // Empty append/replace on empty store is a no-op; non-empty import increments revision.
    let empty_ndjson_report = store
        .import_ndjson("", ImportMode::Append)
        .expect("empty NDJSON append");
    assert_eq!(empty_ndjson_report.imported_count, 0);
    assert_eq!(store.revision(), 6);

    let empty_replace_report = store
        .import_ndjson("", ImportMode::Replace)
        .expect("empty NDJSON replace on empty store");
    assert_eq!(empty_replace_report.replaced_count, 0);
    assert_eq!(store.revision(), 6);

    store.record_discard(sample_entry(ActionActorSegment::Human, "export"));
    assert_eq!(store.revision(), 7);
    let exported = store
        .export_ndjson(&ActionLogFilter::all())
        .expect("export NDJSON");
    let append_report = store
        .import_ndjson(&exported, ImportMode::Append)
        .expect("import NDJSON");
    assert_eq!(append_report.imported_count, 1);
    assert_eq!(store.revision(), 8);

    // Empty Replace on non-empty store clears entries and increments revision.
    let replace_clear = store
        .import_ndjson("", ImportMode::Replace)
        .expect("empty Replace clears store");
    assert_eq!(replace_clear.replaced_count, 2);
    assert_eq!(store.revision(), 9);
}
