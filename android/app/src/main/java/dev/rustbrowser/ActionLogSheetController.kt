package dev.rustbrowser

import android.app.Activity
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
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
import java.util.concurrent.ExecutorService
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicLong

/**
 * Native Android Segmented Action Log Viewer & Export/Import controller.
 *
 * Supports segment filtering (All, Human, AI Agent, LLM), keyword search, automated
 * error-analysis summaries, per-entry deletion, Clear All, and JSON/NDJSON export & import.
 */
internal class ActionLogSheetController(
    private val activity: Activity,
    private val bridge: BrowserBridge,
    private val ffiExecutor: ExecutorService,
    private val onStatusFeedback: (String) -> Unit,
    initialPalette: AndroidChromePalette = AndroidChromePalette.LIGHT
) {
    private val requestGeneration = AtomicLong(0L)
    private var currentPalette: AndroidChromePalette = initialPalette

    internal var activeDialog: AlertDialog? = null
        private set
    internal var activeImportDialog: AlertDialog? = null
        private set

    internal lateinit var rootView: LinearLayout
        private set
    private lateinit var headingView: TextView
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
    private var importDialogContainer: LinearLayout? = null
    private var importFormatLabel: TextView? = null
    private var importModeLabel: TextView? = null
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

    fun invalidatePendingRequests() {
        requestGeneration.incrementAndGet()
    }

    fun buildPanelView(): View {
        val palette = currentPalette
        val root = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(palette.sheetSurface)
        }
        rootView = root

        headingView = TextView(activity).apply {
            text = "Segmented Action Log"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(palette.inkPrimary)
        }
        root.addView(headingView)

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
            val btn = makeButton(
                label = label,
                bgColor = palette.sheetButtonSecondaryBg,
                fgColor = palette.sheetButtonSecondaryText,
                borderColor = palette.sheetBorder,
                desc = "Filter action log by $label"
            ) {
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
            setPadding(dp(10), dp(8), dp(10), dp(8))
            contentDescription = "Search action log entries"
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        styleInput(searchInput, palette)
        searchButton = makeButton(
            label = "Find",
            bgColor = palette.humanAccent,
            fgColor = palette.humanOnAccent,
            borderColor = null,
            desc = "Run action log search"
        ) {
            refresh()
        }
        searchRow.addView(searchInput)
        searchRow.addView(searchButton)
        root.addView(searchRow)

        // Automated Error Analysis banner
        analysisSummaryView = TextView(activity).apply {
            text = "Error analysis: Loading..."
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            layoutParams = matchWrap(topMarginDp = 8)
        }
        styleAnalysisBanner(analysisSummaryView, palette)
        root.addView(analysisSummaryView)

        // Export / Import / Clear row
        val ioRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = matchWrap(topMarginDp = 8)
        }
        exportJsonButton = makeButton(
            label = "JSON",
            bgColor = palette.sheetButtonSecondaryBg,
            fgColor = palette.sheetButtonSecondaryText,
            borderColor = palette.sheetBorder,
            desc = "Export action log as JSON"
        ) {
            exportActionLog(BrowserFfiBridge.ACTION_LOG_FORMAT_JSON, "JSON")
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        exportNdjsonButton = makeButton(
            label = "NDJSON",
            bgColor = palette.sheetButtonSecondaryBg,
            fgColor = palette.sheetButtonSecondaryText,
            borderColor = palette.sheetBorder,
            desc = "Export action log as NDJSON"
        ) {
            exportActionLog(BrowserFfiBridge.ACTION_LOG_FORMAT_NDJSON, "NDJSON")
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        importJsonButton = makeButton(
            label = "Import",
            bgColor = palette.statusInfoBg,
            fgColor = palette.statusInfoText,
            borderColor = palette.sheetBorder,
            desc = "Import action log from JSON or NDJSON"
        ) {
            showImportDialog()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        clearAllButton = makeButton(
            label = "Clear",
            bgColor = palette.statusErrorBg,
            fgColor = palette.statusErrorText,
            borderColor = palette.sheetBorder,
            desc = "Clear all user-facing action log entries"
        ) {
            val gen = requestGeneration.incrementAndGet()
            val scheduled = runOnFfiThread {
                val removed = bridge.actionLogClearAll()
                postToUi {
                    if (requestGeneration.get() != gen) return@postToUi
                    if (removed >= 0L) {
                        showStatus("Cleared $removed log entries.")
                        refresh()
                    } else {
                        showStatus("Could not clear action logs.")
                    }
                }
            }
            if (!scheduled) {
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
        copyPayloadButton = makeButton(
            label = "Copy",
            bgColor = palette.sheetButtonSecondaryBg,
            fgColor = palette.sheetButtonSecondaryText,
            borderColor = palette.sheetBorder,
            desc = "Copy exported action log to clipboard"
        ) {
            copyLastExportedPayload()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(4)
            }
        }
        sharePayloadButton = makeButton(
            label = "Share",
            bgColor = palette.sheetButtonSecondaryBg,
            fgColor = palette.sheetButtonSecondaryText,
            borderColor = palette.sheetBorder,
            desc = "Share exported action log via another app"
        ) {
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
            setTextColor(palette.inkPrimary)
            setPadding(dp(8), dp(8), dp(8), dp(8))
            contentDescription = "Exported action log payload preview"
        }
        exportPreviewScroll = ScrollView(activity).apply {
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                dp(120)
            )
            addView(exportPreviewView)
        }
        styleExportPreview(exportPreviewScroll, exportPreviewView, palette)
        exportPreviewContainer.addView(exportPreviewScroll)
        root.addView(exportPreviewContainer)
        lastExportedPayload?.takeIf { it.isNotBlank() }?.let { updateExportPreview(it) }

        statusView = TextView(activity).apply {
            text = ""
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(palette.statusSuccessText)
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
            setBackgroundColor(currentPalette.sheetSurface)
            addView(buildPanelView())
        }
        val dialog = AlertDialog.Builder(activity)
            .setView(scroll)
            .setNegativeButton("Close", null)
            .create()
        dialog.setOnDismissListener {
            if (activeDialog === dialog) {
                activeDialog = null
                requestGeneration.incrementAndGet()
            }
        }
        activeDialog = dialog
        dialog.show()
    }

    fun applyPalette(palette: AndroidChromePalette) {
        currentPalette = palette
        if (::rootView.isInitialized) {
            rootView.setBackgroundColor(palette.sheetSurface)
            (rootView.parent as? View)?.setBackgroundColor(palette.sheetSurface)
            headingView.setTextColor(palette.inkPrimary)
            updateSegmentHighlight()
            styleInput(searchInput, palette)
            styleButton(searchButton, palette.humanAccent, palette.humanOnAccent, borderColor = null)
            styleAnalysisBanner(analysisSummaryView, palette)
            styleButton(exportJsonButton, palette.sheetButtonSecondaryBg, palette.sheetButtonSecondaryText, palette.sheetBorder)
            styleButton(exportNdjsonButton, palette.sheetButtonSecondaryBg, palette.sheetButtonSecondaryText, palette.sheetBorder)
            styleButton(importJsonButton, palette.statusInfoBg, palette.statusInfoText, palette.sheetBorder)
            styleButton(clearAllButton, palette.statusErrorBg, palette.statusErrorText, palette.sheetBorder)
            styleButton(copyPayloadButton, palette.sheetButtonSecondaryBg, palette.sheetButtonSecondaryText, palette.sheetBorder)
            styleButton(sharePayloadButton, palette.sheetButtonSecondaryBg, palette.sheetButtonSecondaryText, palette.sheetBorder)
            styleExportPreview(exportPreviewScroll, exportPreviewView, palette)
            statusView.setTextColor(palette.statusSuccessText)
            restyleDynamicTree(entriesContainer, palette)
        }
        importDialogContainer?.setBackgroundColor(palette.sheetSurface)
        (importDialogContainer?.parent as? View)?.setBackgroundColor(palette.sheetSurface)
        importPayloadInput?.let { styleInput(it, palette) }
        importPasteButton?.let {
            styleButton(it, palette.sheetButtonSecondaryBg, palette.sheetButtonSecondaryText, palette.sheetBorder)
        }
        importFormatLabel?.setTextColor(palette.inkPrimary)
        importModeLabel?.setTextColor(palette.inkPrimary)
        importFormatJsonRadio?.setTextColor(palette.inkPrimary)
        importFormatNdjsonRadio?.setTextColor(palette.inkPrimary)
        importModeAppendRadio?.setTextColor(palette.inkPrimary)
        importModeReplaceRadio?.setTextColor(palette.inkPrimary)
    }

    fun refresh() {
        if (!::entriesContainer.isInitialized) return
        val gen = requestGeneration.incrementAndGet()
        updateSegmentHighlight()
        val segment = selectedSegment
        val query = searchInput.text?.toString()?.trim()?.takeIf { it.isNotEmpty() }
        analysisSummaryView.text = "Error analysis: Loading..."
        val scheduled = runOnFfiThread {
            val raw = bridge.actionLogQueryJson(segment, query)
            postToUi {
                if (requestGeneration.get() != gen) return@postToUi
                applyQueryResult(raw)
            }
        }
        if (!scheduled) {
            analysisSummaryView.text = "Action log unavailable."
        }
    }

    private fun exportActionLog(format: Int, formatLabel: String) {
        val segment = selectedSegment
        val gen = requestGeneration.incrementAndGet()
        val scheduled = runOnFfiThread {
            val exported = bridge.actionLogExport(format, segment)
            postToUi {
                if (requestGeneration.get() != gen) return@postToUi
                if (exported != null) {
                    lastExportedFormat = format
                    lastExportedPayload = exported
                    updateExportPreview(exported)
                    showStatus("Exported $formatLabel (${exported.length} chars).")
                } else {
                    showStatus("Could not export $formatLabel action log.")
                }
            }
        }
        if (!scheduled) {
            showStatus("Could not export $formatLabel action log.")
        }
    }

    private fun applyQueryResult(raw: String?) {
        val palette = currentPalette
        if (raw == null) {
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
                    tag = ROLE_EMPTY
                    text = "No action log entries match this filter."
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                    setTextColor(palette.inkMuted)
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
                    tag = ROLE_BODY
                    text = "[$actor] $action" + if (detail.isNotBlank()) " — $detail" else ""
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                    setTextColor(palette.inkPrimary)
                    layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                }
                row.addView(label)
                if (entryId >= 0L) {
                    val delBtn = makeButton(
                        label = "Delete",
                        bgColor = palette.statusErrorBg,
                        fgColor = palette.statusErrorText,
                        borderColor = palette.sheetBorder,
                        desc = "Delete action log entry $entryId"
                    ) {
                        val gen = requestGeneration.incrementAndGet()
                        runOnFfiThread {
                            val removed = bridge.actionLogDeleteIds(longArrayOf(entryId))
                            postToUi {
                                if (requestGeneration.get() != gen) return@postToUi
                                if (removed >= 0L) {
                                    showStatus("Deleted entry #$entryId.")
                                    refresh()
                                }
                            }
                        }
                    }.apply {
                        tag = ROLE_DANGER_BUTTON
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
            styleButton(
                btn = btn,
                bgColor = if (active) currentPalette.humanAccent else currentPalette.sheetButtonSecondaryBg,
                fgColor = if (active) currentPalette.humanOnAccent else currentPalette.sheetButtonSecondaryText,
                borderColor = if (active) null else currentPalette.sheetBorder
            )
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
        val palette = currentPalette
        val container = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(16), dp(12), dp(16), dp(8))
            setBackgroundColor(palette.sheetSurface)
        }
        importDialogContainer = container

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
            setPadding(dp(8), dp(8), dp(8), dp(8))
            contentDescription = "Action log payload to import"
            layoutParams = matchWrap()
        }
        styleInput(payloadEdit, palette)
        importPayloadInput = payloadEdit
        container.addView(payloadEdit)

        val pasteBtn = makeButton(
            label = "Paste from Clipboard",
            bgColor = palette.sheetButtonSecondaryBg,
            fgColor = palette.sheetButtonSecondaryText,
            borderColor = palette.sheetBorder,
            desc = "Paste action log payload from clipboard"
        ) {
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
            setTextColor(palette.inkPrimary)
            layoutParams = matchWrap(topMarginDp = 10)
        }
        importFormatLabel = formatLabel
        container.addView(formatLabel)

        val formatGroup = RadioGroup(activity).apply {
            orientation = RadioGroup.HORIZONTAL
            layoutParams = matchWrap(topMarginDp = 4)
        }
        val jsonRadio = RadioButton(activity).apply {
            id = View.generateViewId()
            text = "JSON"
            minHeight = dp(48)
            setTextColor(palette.inkPrimary)
            contentDescription = "Import as JSON format"
        }
        val ndjsonRadio = RadioButton(activity).apply {
            id = View.generateViewId()
            text = "NDJSON"
            minHeight = dp(48)
            setTextColor(palette.inkPrimary)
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
            setTextColor(palette.inkPrimary)
            layoutParams = matchWrap(topMarginDp = 8)
        }
        importModeLabel = modeLabel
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
            setTextColor(palette.inkPrimary)
            contentDescription = "Append imported entries to existing action log"
        }
        val replaceRadio = RadioButton(activity).apply {
            id = View.generateViewId()
            text = "Replace"
            minHeight = dp(48)
            setTextColor(palette.inkPrimary)
            contentDescription = "Replace existing action log with imported entries"
        }
        modeGroup.addView(appendRadio)
        modeGroup.addView(replaceRadio)
        importModeAppendRadio = appendRadio
        importModeReplaceRadio = replaceRadio
        container.addView(modeGroup)

        val scroll = ScrollView(activity).apply {
            setBackgroundColor(palette.sheetSurface)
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
                val gen = requestGeneration.incrementAndGet()
                val scheduled = runOnFfiThread {
                    val rep = bridge.actionLogImport(format, mode, payload)
                    postToUi {
                        if (requestGeneration.get() != gen) return@postToUi
                        if (rep != null) {
                            val modeText = if (mode == BrowserFfiBridge.ACTION_LOG_IMPORT_REPLACE) "Replaced" else "Imported"
                            showStatus("$modeText action log entries.")
                            refresh()
                        } else {
                            showStatus("Could not import action log payload.")
                        }
                    }
                }
                if (!scheduled) {
                    showStatus("Could not import action log payload.")
                }
            }
            .create()
        activeImportDialog = dialog
        dialog.show()
    }

    private fun runOnFfiThread(block: () -> Unit): Boolean {
        if (ffiExecutor.isShutdown) return false
        return try {
            ffiExecutor.execute {
                if (!activity.isFinishing && !activity.isDestroyed) {
                    block()
                }
            }
            true
        } catch (_: RejectedExecutionException) {
            false
        }
    }

    private fun postToUi(block: () -> Unit) {
        if (activity.isFinishing || activity.isDestroyed) return
        activity.runOnUiThread {
            if (!activity.isFinishing && !activity.isDestroyed) {
                block()
            }
        }
    }

    private fun restyleDynamicTree(view: View, palette: AndroidChromePalette) {
        when (view.tag) {
            ROLE_BODY -> (view as? TextView)?.setTextColor(palette.inkPrimary)
            ROLE_EMPTY -> (view as? TextView)?.setTextColor(palette.inkMuted)
            ROLE_DANGER_BUTTON -> (view as? Button)?.let {
                styleButton(it, palette.statusErrorBg, palette.statusErrorText, palette.sheetBorder)
            }
        }
        if (view is ViewGroup) {
            for (i in 0 until view.childCount) {
                restyleDynamicTree(view.getChildAt(i), palette)
            }
        }
    }

    private fun styleAnalysisBanner(banner: TextView, palette: AndroidChromePalette) {
        banner.setTextColor(palette.statusInfoText)
        banner.background = GradientDrawable().apply {
            setColor(palette.statusInfoBg)
            setStroke(dp(1), palette.sheetBorder)
            cornerRadius = dp(8).toFloat()
        }
    }

    private fun styleExportPreview(scroll: ScrollView, view: TextView, palette: AndroidChromePalette) {
        view.setTextColor(palette.inkPrimary)
        scroll.background = GradientDrawable().apply {
            setColor(palette.sheetSurfaceElevated)
            setStroke(dp(1), palette.sheetBorder)
            cornerRadius = dp(8).toFloat()
        }
    }

    private fun styleInput(input: EditText, palette: AndroidChromePalette) {
        input.setTextColor(palette.inkPrimary)
        input.setHintTextColor(palette.inkMuted)
        input.background = GradientDrawable().apply {
            setColor(palette.sheetSurfaceElevated)
            setStroke(dp(1), palette.sheetBorder)
            cornerRadius = dp(8).toFloat()
        }
    }

    private fun styleButton(btn: Button, bgColor: Int, fgColor: Int, borderColor: Int?) {
        btn.setTextColor(fgColor)
        btn.background = GradientDrawable().apply {
            setColor(bgColor)
            if (borderColor != null) {
                setStroke(dp(1), borderColor)
            }
            cornerRadius = dp(8).toFloat()
        }
    }

    private fun showStatus(msg: String) {
        statusView.text = msg
        statusView.setTextColor(currentPalette.statusSuccessText)
        statusView.visibility = View.VISIBLE
        onStatusFeedback(msg)
    }

    private fun makeButton(
        label: String,
        bgColor: Int,
        fgColor: Int,
        borderColor: Int?,
        desc: String,
        onClick: () -> Unit
    ): Button = Button(activity).apply {
        text = label
        isAllCaps = false
        minHeight = dp(48)
        minimumHeight = dp(48)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        styleButton(this, bgColor, fgColor, borderColor)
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
        private const val ROLE_BODY = "action_log_body"
        private const val ROLE_EMPTY = "action_log_empty"
        private const val ROLE_DANGER_BUTTON = "action_log_danger_button"
    }
}
