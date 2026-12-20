package dev.rustbrowser

import android.app.Activity
import android.app.AlertDialog
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject

/**
 * Native Android Segmented Action Log Viewer & Export/Import controller.
 *
 * Supports segment filtering (All, Human, AI Agent, LLM), keyword search, automated
 * error-analysis summaries, per-entry deletion, Clear All, and JSON/NDJSON export & import.
 */
internal class ActionLogSheetController(
    private val activity: Activity,
    private val bridge: BrowserBridge,
    private val onStatusFeedback: (String) -> Unit
) {
    internal var activeDialog: AlertDialog? = null
        private set

    internal lateinit var searchInput: EditText
        private set
    internal lateinit var searchButton: Button
        private set
    internal lateinit var analysisSummaryView: TextView
        private set
    internal lateinit var statusView: TextView
        private set
    internal lateinit var entriesContainer: LinearLayout
        private set
    internal lateinit var exportJsonButton: Button
        private set
    internal lateinit var exportNdjsonButton: Button
        private set
    internal lateinit var importJsonButton: Button
        private set
    internal lateinit var clearAllButton: Button
        private set
    internal val segmentButtons = linkedMapOf<Int, Button>()

    internal var lastExportedPayload: String? = null
        private set
    internal var lastExportedFormat: Int = BrowserFfiBridge.ACTION_LOG_FORMAT_JSON
        private set
    private var selectedSegment: Int = BrowserFfiBridge.ACTION_LOG_SEGMENT_ALL

    fun buildPanelView(): View {
        val root = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(Color.parseColor("#F8FAFC"))
        }

        val heading = TextView(activity).apply {
            text = "Segmented Action Log"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(Color.parseColor("#0F172A"))
        }
        root.addView(heading)

        // Segment tabs row
        val segRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = matchWrap(topMarginDp = 8)
        }
        segmentButtons.clear()
        val segments = listOf(
            BrowserFfiBridge.ACTION_LOG_SEGMENT_ALL to "All",
            BrowserFfiBridge.ACTION_LOG_SEGMENT_HUMAN to "Human",
            BrowserFfiBridge.ACTION_LOG_SEGMENT_AI_AGENT to "AI",
            BrowserFfiBridge.ACTION_LOG_SEGMENT_NON_AGENTIC_LLM to "LLM"
        )
        for ((code, label) in segments) {
            val btn = makeButton(label, "#E2E8F0", "#0F172A", "Filter action log by $label") {
                selectedSegment = code
                refresh()
            }.apply {
                layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                    marginEnd = dp(4)
                }
            }
            segmentButtons[code] = btn
            segRow.addView(btn)
        }
        root.addView(segRow)

        // Search row
        val searchRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = matchWrap(topMarginDp = 8)
        }
        searchInput = EditText(activity).apply {
            hint = "Search action log..."
            minHeight = dp(48)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            contentDescription = "Search action log entries"
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        searchButton = makeButton("Find", "#2563EB", "#FFFFFF", "Run action log search") {
            refresh()
        }
        searchRow.addView(searchInput)
        searchRow.addView(searchButton)
        root.addView(searchRow)

        // Automated Error Analysis banner
        analysisSummaryView = TextView(activity).apply {
            text = "Error analysis: Loading..."
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTextColor(Color.parseColor("#1E293B"))
            setPadding(dp(10), dp(8), dp(10), dp(8))
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#EFF6FF"))
                setStroke(dp(1), Color.parseColor("#BFDBFE"))
                cornerRadius = dp(8).toFloat()
            }
            layoutParams = matchWrap(topMarginDp = 8)
        }
        root.addView(analysisSummaryView)

        // Export / Import / Clear row
        val ioRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = matchWrap(topMarginDp = 8)
        }
        exportJsonButton = makeButton("JSON", "#E2E8F0", "#0F172A", "Export action log as JSON") {
            val exported = bridge.actionLogExport(BrowserFfiBridge.ACTION_LOG_FORMAT_JSON, selectedSegment)
            if (exported != null) {
                lastExportedFormat = BrowserFfiBridge.ACTION_LOG_FORMAT_JSON
                lastExportedPayload = exported
                showStatus("Exported JSON (${exported.length} chars).")
            } else {
                showStatus("Could not export JSON action log.")
            }
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        exportNdjsonButton = makeButton("NDJSON", "#E2E8F0", "#0F172A", "Export action log as NDJSON") {
            val exported = bridge.actionLogExport(BrowserFfiBridge.ACTION_LOG_FORMAT_NDJSON, selectedSegment)
            if (exported != null) {
                lastExportedFormat = BrowserFfiBridge.ACTION_LOG_FORMAT_NDJSON
                lastExportedPayload = exported
                showStatus("Exported NDJSON (${exported.length} chars).")
            } else {
                showStatus("Could not export NDJSON action log.")
            }
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        importJsonButton = makeButton("Import", "#DBEAFE", "#1D4ED8", "Import last exported action log") {
            val payload = lastExportedPayload
            if (payload.isNullOrBlank()) {
                showStatus("Export a log first or provide JSON to import.")
                return@makeButton
            }
            val rep = bridge.actionLogImport(
                lastExportedFormat,
                BrowserFfiBridge.ACTION_LOG_IMPORT_APPEND,
                payload
            )
            if (rep != null) {
                showStatus("Imported action log entries.")
                refresh()
            } else {
                showStatus("Could not import action log payload.")
            }
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        clearAllButton = makeButton("Clear", "#FEE2E2", "#B91C1C", "Clear all user-facing action log entries") {
            val removed = bridge.actionLogClearAll()
            if (removed >= 0L) {
                showStatus("Cleared $removed log entries.")
                refresh()
            } else {
                showStatus("Could not clear action logs.")
            }
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        ioRow.addView(exportJsonButton)
        ioRow.addView(exportNdjsonButton)
        ioRow.addView(importJsonButton)
        ioRow.addView(clearAllButton)
        root.addView(ioRow)

        statusView = TextView(activity).apply {
            text = ""
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(Color.parseColor("#15803D"))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            visibility = View.GONE
            layoutParams = matchWrap(topMarginDp = 6)
        }
        root.addView(statusView)

        entriesContainer = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = matchWrap(topMarginDp = 8)
        }
        root.addView(entriesContainer)

        refresh()
        return root
    }

    fun showModalSheet() {
        activeDialog?.dismiss()
        val scroll = ScrollView(activity).apply {
            addView(buildPanelView())
        }
        val dialog = AlertDialog.Builder(activity)
            .setView(scroll)
            .setNegativeButton("Close", null)
            .create()
        activeDialog = dialog
        dialog.show()
    }

    fun refresh() {
        if (!::entriesContainer.isInitialized) return
        updateSegmentHighlight()
        val query = searchInput.text?.toString()?.trim()?.takeIf { it.isNotEmpty() }
        val raw = bridge.actionLogQueryJson(selectedSegment, query) ?: run {
            analysisSummaryView.text = "Action log unavailable."
            return
        }
        try {
            val obj = JSONObject(raw)
            val analysis = obj.optJSONObject("analysis_report")
            val summaryText = formatAnalysisSummary(analysis, obj.optInt("total_count", 0))
            analysisSummaryView.text = "Analysis: $summaryText"

            entriesContainer.removeAllViews()
            val entries = obj.optJSONArray("entries")
            if (entries == null || entries.length() == 0) {
                entriesContainer.addView(TextView(activity).apply {
                    text = "No action log entries match this filter."
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                    setTextColor(Color.parseColor("#64748B"))
                })
                return
            }
            for (i in 0 until entries.length()) {
                val entry = entries.getJSONObject(i)
                val entryId = if (entry.has("entry_id") && !entry.isNull("entry_id")) {
                    entry.optLong("entry_id", -1L)
                } else {
                    entry.optLong("id", -1L)
                }
                val actor = formatSegmentActor(entry)
                val action = entry.optString("action_kind", "").ifBlank {
                    entry.optString("action", "event")
                }
                val detail = entry.optString("summary", "").ifBlank {
                    entry.optString("detail", "")
                }
                val row = LinearLayout(activity).apply {
                    orientation = LinearLayout.HORIZONTAL
                    layoutParams = matchWrap(topMarginDp = 6)
                }
                val label = TextView(activity).apply {
                    text = "[$actor] $action" + if (detail.isNotBlank()) " — $detail" else ""
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    setTextColor(Color.parseColor("#1E293B"))
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                }
                row.addView(label)
                if (entryId >= 0L) {
                    val delBtn = makeButton("Delete", "#FEE2E2", "#B91C1C", "Delete action log entry $entryId") {
                        val removed = bridge.actionLogDeleteIds(longArrayOf(entryId))
                        if (removed >= 0L) {
                            showStatus("Deleted entry #$entryId.")
                            refresh()
                        }
                    }
                    row.addView(delBtn)
                }
                entriesContainer.addView(row)
            }
        } catch (_: Exception) {
            analysisSummaryView.text = "Unable to parse action log data."
        }
    }

    private fun formatAnalysisSummary(analysis: JSONObject?, fallbackTotal: Int): String {
        if (analysis == null) return "Total entries: $fallbackTotal"
        if (!analysis.isNull("summary")) {
            val explicit = analysis.optString("summary", "").trim()
            if (explicit.isNotEmpty()) return explicit
        }
        val findingsCount = analysis.optJSONArray("findings")?.length() ?: 0
        val denials = analysis.optInt("policy_denial_count", 0)
        val rollbacks = analysis.optInt("rollback_count", 0)
        val analyzed = analysis.optInt("total_entries_analyzed", fallbackTotal)
        return if (findingsCount == 0 && denials == 0 && rollbacks == 0) {
            "No recurring issues ($analyzed analyzed)."
        } else {
            "$findingsCount finding(s), $denials policy denial(s), $rollbacks rollback(s) ($analyzed analyzed)."
        }
    }

    private fun formatSegmentActor(entry: JSONObject): String {
        if (!entry.isNull("segment")) {
            when (entry.optString("segment", "").trim().lowercase()) {
                "human" -> return "Human"
                "ai_agent" -> return "AI Agent"
                "non_agentic_llm" -> return "Non-Agentic LLM"
            }
        }
        return entry.optString("actor", "").ifBlank { "System" }
    }

    private fun updateSegmentHighlight() {
        for ((code, btn) in segmentButtons) {
            val active = code == selectedSegment
            btn.setTextColor(if (active) Color.WHITE else Color.parseColor("#0F172A"))
            btn.background = GradientDrawable().apply {
                setColor(Color.parseColor(if (active) "#2563EB" else "#E2E8F0"))
                cornerRadius = dp(8).toFloat()
            }
        }
    }

    private fun showStatus(msg: String) {
        statusView.text = msg
        statusView.visibility = View.VISIBLE
        onStatusFeedback(msg)
    }

    private fun makeButton(
        label: String,
        bgHex: String,
        fgHex: String,
        desc: String,
        onClick: () -> Unit
    ): Button = Button(activity).apply {
        text = label
        isAllCaps = false
        minHeight = dp(48)
        minimumHeight = dp(48)
        setTextColor(Color.parseColor(fgHex))
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        background = GradientDrawable().apply {
            setColor(Color.parseColor(bgHex))
            cornerRadius = dp(8).toFloat()
        }
        contentDescription = desc
        setOnClickListener { onClick() }
    }

    private fun matchWrap(topMarginDp: Int = 0) = LinearLayout.LayoutParams(
        ViewGroup.LayoutParams.MATCH_PARENT,
        ViewGroup.LayoutParams.WRAP_CONTENT
    ).apply {
        topMargin = dp(topMarginDp)
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            activity.resources.displayMetrics
        ).toInt()
}
