package dev.rustbrowser

import android.app.Activity
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.InputType
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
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
    internal var activeImportDialog: AlertDialog? = null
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
    internal lateinit var copyPayloadButton: Button
        private set
    internal lateinit var sharePayloadButton: Button
        private set
    internal lateinit var exportPreviewContainer: LinearLayout
        private set
    internal lateinit var exportPreviewScroll: ScrollView
        private set
    internal lateinit var exportPreviewView: TextView
        private set
    internal var importPayloadInput: EditText? = null
        private set
    internal var importPasteButton: Button? = null
        private set
    internal var importFormatJsonRadio: RadioButton? = null
        private set
    internal var importFormatNdjsonRadio: RadioButton? = null
        private set
    internal var importModeAppendRadio: RadioButton? = null
        private set
    internal var importModeReplaceRadio: RadioButton? = null
        private set
    internal var shareIntentLauncher: (Intent) -> Unit = { intent ->
        activity.startActivity(intent)
    }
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
                updateExportPreview(exported)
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
                updateExportPreview(exported)
                showStatus("Exported NDJSON (${exported.length} chars).")
            } else {
                showStatus("Could not export NDJSON action log.")
            }
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        importJsonButton = makeButton("Import", "#DBEAFE", "#1D4ED8", "Import action log from JSON or NDJSON") {
            showImportDialog()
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

        // Export preview + Copy / Share controls
        val exportActionsRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = matchWrap(topMarginDp = 6)
        }
        copyPayloadButton = makeButton("Copy", "#E2E8F0", "#0F172A", "Copy exported action log to clipboard") {
            copyLastExportedPayload()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        sharePayloadButton = makeButton("Share", "#E2E8F0", "#0F172A", "Share exported action log via another app") {
            shareLastExportedPayload()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        exportActionsRow.addView(copyPayloadButton)
        exportActionsRow.addView(sharePayloadButton)
        root.addView(exportActionsRow)

        exportPreviewContainer = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            visibility = View.GONE
            layoutParams = matchWrap(topMarginDp = 6)
        }
        exportPreviewView = TextView(activity).apply {
            text = ""
            setTextIsSelectable(true)
            typeface = Typeface.MONOSPACE
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setTextColor(Color.parseColor("#0F172A"))
            setPadding(dp(8), dp(8), dp(8), dp(8))
            contentDescription = "Exported action log payload preview"
        }
        exportPreviewScroll = ScrollView(activity).apply {
            background = GradientDrawable().apply {
                setColor(Color.WHITE)
                setStroke(dp(1), Color.parseColor("#CBD5E1"))
                cornerRadius = dp(8).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(120)
            )
            addView(exportPreviewView)
        }
        exportPreviewContainer.addView(exportPreviewScroll)
        root.addView(exportPreviewContainer)
        lastExportedPayload?.takeIf { it.isNotBlank() }?.let { updateExportPreview(it) }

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

    private fun updateExportPreview(payload: String) {
        if (!::exportPreviewView.isInitialized || !::exportPreviewContainer.isInitialized) return
        exportPreviewView.text = if (payload.length > MAX_PREVIEW_CHARS) {
            payload.take(MAX_PREVIEW_CHARS) +
                "\n… (preview truncated; ${payload.length} chars total — Copy or Share uses the full payload)"
        } else {
            payload
        }
        exportPreviewContainer.visibility = View.VISIBLE
    }

    private fun copyLastExportedPayload() {
        val payload = lastExportedPayload
        if (payload.isNullOrBlank()) {
            showStatus("Export a log first before copying.")
            return
        }
        val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        if (clipboard == null) {
            showStatus("Clipboard service is unavailable on this device.")
            return
        }
        clipboard.setPrimaryClip(ClipData.newPlainText("Rust Browser Action Log", payload))
        showStatus("Copied action log (${payload.length} chars) to clipboard.")
    }

    private fun shareLastExportedPayload() {
        val payload = lastExportedPayload
        if (payload.isNullOrBlank()) {
            showStatus("Export a log first before sharing.")
            return
        }
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "Rust Browser Action Log")
            putExtra(Intent.EXTRA_TEXT, payload)
        }
        val chooser = Intent.createChooser(sendIntent, "Share Action Log")
        try {
            shareIntentLauncher(chooser)
            showStatus("Opened share sheet for action log.")
        } catch (_: ActivityNotFoundException) {
            showStatus("No app is available to share plain text on this device.")
        }
    }

    private fun showImportDialog() {
        activeImportDialog?.dismiss()
        val container = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(8))
        }

        val payloadEdit = EditText(activity).apply {
            hint = "Paste JSON array or NDJSON lines..."
            setText(lastExportedPayload.orEmpty())
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE
            isSingleLine = false
            minLines = 4
            maxLines = 8
            minHeight = dp(96)
            gravity = Gravity.TOP or Gravity.START
            typeface = Typeface.MONOSPACE
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            contentDescription = "Action log payload to import"
            layoutParams = matchWrap()
        }
        importPayloadInput = payloadEdit
        container.addView(payloadEdit)

        val pasteBtn = makeButton("Paste from Clipboard", "#E2E8F0", "#0F172A", "Paste action log payload from clipboard") {
            val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            val clipText = clipboard?.primaryClip
                ?.takeIf { it.itemCount > 0 }
                ?.getItemAt(0)
                ?.coerceToText(activity)
                ?.toString()
            if (!clipText.isNullOrBlank()) {
                payloadEdit.setText(clipText)
                showStatus("Pasted ${clipText.length} chars from clipboard.")
            } else {
                showStatus("Clipboard is empty.")
            }
        }.apply {
            layoutParams = matchWrap(topMarginDp = 8)
        }
        importPasteButton = pasteBtn
        container.addView(pasteBtn)

        val formatLabel = TextView(activity).apply {
            text = "Format"
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTextColor(Color.parseColor("#0F172A"))
            layoutParams = matchWrap(topMarginDp = 10)
        }
        container.addView(formatLabel)

        val formatGroup = RadioGroup(activity).apply {
            orientation = RadioGroup.HORIZONTAL
            layoutParams = matchWrap(topMarginDp = 4)
        }
        val jsonRadio = RadioButton(activity).apply {
            id = View.generateViewId()
            text = "JSON"
            minHeight = dp(48)
            contentDescription = "Import as JSON format"
        }
        val ndjsonRadio = RadioButton(activity).apply {
            id = View.generateViewId()
            text = "NDJSON"
            minHeight = dp(48)
            contentDescription = "Import as NDJSON format"
        }
        formatGroup.addView(jsonRadio)
        formatGroup.addView(ndjsonRadio)
        if (lastExportedFormat == BrowserFfiBridge.ACTION_LOG_FORMAT_NDJSON) {
            ndjsonRadio.isChecked = true
        } else {
            jsonRadio.isChecked = true
        }
        importFormatJsonRadio = jsonRadio
        importFormatNdjsonRadio = ndjsonRadio
        container.addView(formatGroup)

        val modeLabel = TextView(activity).apply {
            text = "Import Mode"
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTextColor(Color.parseColor("#0F172A"))
            layoutParams = matchWrap(topMarginDp = 8)
        }
        container.addView(modeLabel)

        val modeGroup = RadioGroup(activity).apply {
            orientation = RadioGroup.HORIZONTAL
            layoutParams = matchWrap(topMarginDp = 4)
        }
        val appendRadio = RadioButton(activity).apply {
            id = View.generateViewId()
            text = "Append"
            minHeight = dp(48)
            isChecked = true
            contentDescription = "Append imported entries to existing action log"
        }
        val replaceRadio = RadioButton(activity).apply {
            id = View.generateViewId()
            text = "Replace"
            minHeight = dp(48)
            contentDescription = "Replace existing action log with imported entries"
        }
        modeGroup.addView(appendRadio)
        modeGroup.addView(replaceRadio)
        importModeAppendRadio = appendRadio
        importModeReplaceRadio = replaceRadio
        container.addView(modeGroup)

        val scroll = ScrollView(activity).apply {
            addView(container)
        }
        val dialog = AlertDialog.Builder(activity)
            .setTitle("Import Action Log")
            .setView(scroll)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Import") { _, _ ->
                val payload = payloadEdit.text?.toString().orEmpty()
                if (payload.isBlank()) {
                    showStatus("Provide JSON or NDJSON payload to import.")
                    return@setPositiveButton
                }
                val format = if (ndjsonRadio.isChecked) {
                    BrowserFfiBridge.ACTION_LOG_FORMAT_NDJSON
                } else {
                    BrowserFfiBridge.ACTION_LOG_FORMAT_JSON
                }
                val mode = if (replaceRadio.isChecked) {
                    BrowserFfiBridge.ACTION_LOG_IMPORT_REPLACE
                } else {
                    BrowserFfiBridge.ACTION_LOG_IMPORT_APPEND
                }
                val rep = bridge.actionLogImport(format, mode, payload)
                if (rep != null) {
                    val modeText = if (mode == BrowserFfiBridge.ACTION_LOG_IMPORT_REPLACE) "Replaced" else "Imported"
                    showStatus("$modeText action log entries.")
                    refresh()
                } else {
                    showStatus("Could not import action log payload.")
                }
            }
            .create()
        activeImportDialog = dialog
        dialog.show()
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

    companion object {
        internal const val MAX_PREVIEW_CHARS = 4_000
    }
}
