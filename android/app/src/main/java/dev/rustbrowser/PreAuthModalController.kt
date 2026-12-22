package dev.rustbrowser

import android.app.Activity
import android.app.AlertDialog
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
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject
import java.util.concurrent.ExecutorService
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicLong

/**
 * Native Android Pre-Authorization Modal Controller matching the approved Stitch design.
 *
 * Displays the pending agent action's origin, action kind, risk badge, agent note callout,
 * optional human message input, and five stacked >=48dp decision buttons:
 * Allow Once, Allow N Times, Allow for Session, Allow Permanently, and Deny.
 */
internal class PreAuthModalController(
    private val activity: Activity,
    private val bridge: BrowserBridge,
    private val ffiExecutor: ExecutorService,
    initialPalette: AndroidChromePalette = AndroidChromePalette.LIGHT,
    private val onDecisionSubmitted: (String) -> Unit
) {
    internal data class PendingPreAuthPrompt(
        val origin: String,
        val actionKind: String,
        val riskLevel: String,
        val agentMessage: String?
    )

    private val requestGeneration = AtomicLong(0L)
    private var currentPalette: AndroidChromePalette = initialPalette
    private var currentRiskUpper: String = "HIGH"

    internal var activeDialog: AlertDialog? = null
        private set
    internal var lastShownKey: String? = null
        private set

    internal var dialogContainer: LinearLayout? = null
        private set
    private var titleView: TextView? = null
    private var originFieldView: TextView? = null
    private var actionFieldView: TextView? = null
    private var noteBoxView: TextView? = null
    private var countLabelView: TextView? = null

    internal var messageInput: EditText? = null
        private set
    internal var allowTimesInput: EditText? = null
        private set
    internal var allowOnceButton: Button? = null
        private set
    internal var allowTimesButton: Button? = null
        private set
    internal var allowSessionButton: Button? = null
        private set
    internal var allowPermanentlyButton: Button? = null
        private set
    internal var denyButton: Button? = null
        private set
    internal var riskBadgeView: TextView? = null
        private set
    internal var statusAnnouncementView: TextView? = null
        private set

    fun pollAndShowIfPending(): Boolean {
        val gen = requestGeneration.incrementAndGet()
        var shown = false
        val scheduled = runOnFfiThread {
            val raw = bridge.pendingPreAuthJson()
            val prompt = raw?.let { parsePendingPrompt(it) }
            postToUi {
                if (requestGeneration.get() == gen && prompt != null) {
                    shown = showIfPending(prompt)
                }
            }
        }
        return scheduled && shown
    }

    fun showIfPending(prompt: PendingPreAuthPrompt?): Boolean {
        if (prompt == null) return false
        val key = "${prompt.origin}|${prompt.actionKind}|${prompt.riskLevel}"
        if (activeDialog?.isShowing == true && lastShownKey == key) {
            return true
        }
        showPrompt(prompt)
        return true
    }

    fun showPrompt(prompt: PendingPreAuthPrompt) {
        dismiss()
        lastShownKey = "${prompt.origin}|${prompt.actionKind}|${prompt.riskLevel}"
        val palette = currentPalette

        val container = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(18), dp(20), dp(18))
            setBackgroundColor(palette.sheetSurface)
        }
        dialogContainer = container

        // Header row: Title + Risk Pill Badge
        val headerRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }
        val title = TextView(activity).apply {
            text = "Pre-Authorization Required"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(palette.inkPrimary)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            contentDescription = "Pre-Authorization Required dialog"
        }
        titleView = title
        val riskUpper = prompt.riskLevel.trim().uppercase().ifEmpty { "HIGH" }
        currentRiskUpper = riskUpper
        val badge = TextView(activity).apply {
            text = "$riskUpper RISK"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setPadding(dp(10), dp(4), dp(10), dp(4))
            contentDescription = "Risk level: $riskUpper risk"
        }
        styleRiskBadge(badge, riskUpper, palette)
        riskBadgeView = badge
        headerRow.addView(title)
        headerRow.addView(badge)
        container.addView(headerRow)

        // Origin & Action details
        val originLabel = makeFieldLabel("Origin", prompt.origin, palette)
        val actionLabel = makeFieldLabel("Action", prompt.actionKind, palette)
        originFieldView = originLabel
        actionFieldView = actionLabel
        container.addView(originLabel)
        container.addView(actionLabel)

        // Agent Note callout box
        val noteText = prompt.agentMessage?.takeIf { it.isNotBlank() }
            ?: "The AI agent is requesting permission to perform this action on your behalf."
        val noteBox = TextView(activity).apply {
            text = "Agent Note: $noteText"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setPadding(dp(12), dp(10), dp(12), dp(10))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dp(10)
            }
            contentDescription = "Agent note: $noteText"
        }
        styleNoteBox(noteBox, palette)
        noteBoxView = noteBox
        container.addView(noteBox)

        // Optional human message to agent
        val msgEdit = EditText(activity).apply {
            hint = "Message to Agent (optional)"
            minHeight = dp(48)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            contentDescription = "Optional message to send back to the AI agent"
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dp(12)
            }
        }
        styleInput(msgEdit, palette)
        messageInput = msgEdit
        container.addView(msgEdit)

        // Allow N Times count row
        val countRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dp(6)
            }
        }
        val countLabel = TextView(activity).apply {
            text = "Count for Allow N Times:"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTextColor(palette.inkMuted)
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        countLabelView = countLabel
        val countEdit = EditText(activity).apply {
            setText("3")
            inputType = InputType.TYPE_CLASS_NUMBER
            minHeight = dp(48)
            minWidth = dp(64)
            gravity = Gravity.CENTER
            setPadding(dp(8), dp(6), dp(8), dp(6))
            contentDescription = "Number of allowed times"
        }
        styleInput(countEdit, palette)
        allowTimesInput = countEdit
        countRow.addView(countLabel)
        countRow.addView(countEdit)
        container.addView(countRow)

        val statusView = TextView(activity).apply {
            text = ""
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(palette.statusErrorText)
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            visibility = View.GONE
        }
        statusAnnouncementView = statusView
        container.addView(statusView)

        val maxRiskCode = when (riskUpper) {
            "CRITICAL" -> BrowserFfiBridge.RISK_CRITICAL
            "HIGH" -> BrowserFfiBridge.RISK_HIGH
            "MEDIUM" -> BrowserFfiBridge.RISK_MEDIUM
            else -> BrowserFfiBridge.RISK_LOW
        }

        fun submitDecision(decisionCode: Int, label: String) {
            val count = allowTimesInput?.text?.toString()?.trim()?.toIntOrNull()?.coerceAtLeast(1) ?: 1
            val message = messageInput?.text?.toString()?.trim()?.takeIf { it.isNotEmpty() }
            val gen = requestGeneration.incrementAndGet()
            val scheduled = runOnFfiThread {
                val result = bridge.submitPreAuthDecisionWithMessage(
                    origin = prompt.origin,
                    actionKind = prompt.actionKind,
                    decision = decisionCode,
                    allowTimesCount = count,
                    maxRiskLevel = maxRiskCode,
                    rationale = "User selected $label in Android pre-authorization dialog",
                    humanMessage = message
                )
                postToUi {
                    if (requestGeneration.get() != gen) return@postToUi
                    if (result != null) {
                        dismiss()
                        onDecisionSubmitted("Permission updated: $label for ${prompt.origin}")
                    } else {
                        statusView.text = "Could not record your decision. Please try again."
                        statusView.setTextColor(currentPalette.statusErrorText)
                        statusView.visibility = View.VISIBLE
                    }
                }
            }
            if (!scheduled) {
                statusView.text = "Could not record your decision. Please try again."
                statusView.setTextColor(currentPalette.statusErrorText)
                statusView.visibility = View.VISIBLE
            }
        }

        // Five stacked >=48dp decision buttons
        val btnAllowOnce = makeDecisionButton(
            label = "Allow Once",
            bgColor = palette.humanAccent,
            fgColor = palette.humanOnAccent,
            borderColor = null,
            desc = "Allow this action one time only"
        ) { submitDecision(BrowserFfiBridge.PREAUTH_ALLOW_ONCE, "Allow Once") }
        allowOnceButton = btnAllowOnce
        container.addView(btnAllowOnce)

        val btnAllowTimes = makeDecisionButton(
            label = "Allow N Times",
            bgColor = palette.sheetButtonSecondaryBg,
            fgColor = palette.sheetButtonSecondaryText,
            borderColor = palette.sheetBorder,
            desc = "Allow this action a specified number of times"
        ) { submitDecision(BrowserFfiBridge.PREAUTH_ALLOW_TIMES, "Allow N Times") }
        allowTimesButton = btnAllowTimes
        container.addView(btnAllowTimes)

        val btnAllowSession = makeDecisionButton(
            label = "Allow for Session",
            bgColor = palette.sheetButtonSecondaryBg,
            fgColor = palette.sheetButtonSecondaryText,
            borderColor = palette.sheetBorder,
            desc = "Allow this action for the current browsing session"
        ) { submitDecision(BrowserFfiBridge.PREAUTH_ALLOW_FOR_SESSION, "Allow for Session") }
        allowSessionButton = btnAllowSession
        container.addView(btnAllowSession)

        val btnAllowPerm = makeDecisionButton(
            label = "Allow Permanently",
            bgColor = palette.sheetWarningBg,
            fgColor = palette.sheetWarningText,
            borderColor = palette.sheetBorder,
            desc = "Always allow this action on this site until revoked"
        ) { submitDecision(BrowserFfiBridge.PREAUTH_ALLOW_PERMANENTLY, "Allow Permanently") }
        allowPermanentlyButton = btnAllowPerm
        container.addView(btnAllowPerm)

        val btnDeny = makeDecisionButton(
            label = "Deny",
            bgColor = palette.statusErrorBg,
            fgColor = palette.statusErrorText,
            borderColor = palette.sheetBorder,
            desc = "Deny this action and keep the AI paused"
        ) { submitDecision(BrowserFfiBridge.PREAUTH_DENY, "Deny") }
        denyButton = btnDeny
        container.addView(btnDeny)

        val scroll = ScrollView(activity).apply {
            setBackgroundColor(palette.sheetSurface)
            addView(container)
        }
        val dialog = AlertDialog.Builder(activity)
            .setView(scroll)
            .setCancelable(false)
            .create()
        dialog.setOnDismissListener {
            if (activeDialog === dialog) {
                activeDialog = null
                lastShownKey = null
                requestGeneration.incrementAndGet()
            }
        }
        activeDialog = dialog
        dialog.show()
    }

    fun applyPalette(palette: AndroidChromePalette) {
        currentPalette = palette
        dialogContainer?.setBackgroundColor(palette.sheetSurface)
        (dialogContainer?.parent as? View)?.setBackgroundColor(palette.sheetSurface)
        titleView?.setTextColor(palette.inkPrimary)
        originFieldView?.setTextColor(palette.inkPrimary)
        actionFieldView?.setTextColor(palette.inkPrimary)
        countLabelView?.setTextColor(palette.inkMuted)
        riskBadgeView?.let { styleRiskBadge(it, currentRiskUpper, palette) }
        noteBoxView?.let { styleNoteBox(it, palette) }
        messageInput?.let { styleInput(it, palette) }
        allowTimesInput?.let { styleInput(it, palette) }
        statusAnnouncementView?.setTextColor(palette.statusErrorText)
        allowOnceButton?.let {
            styleDecisionButton(it, palette.humanAccent, palette.humanOnAccent, borderColor = null)
        }
        allowTimesButton?.let {
            styleDecisionButton(it, palette.sheetButtonSecondaryBg, palette.sheetButtonSecondaryText, palette.sheetBorder)
        }
        allowSessionButton?.let {
            styleDecisionButton(it, palette.sheetButtonSecondaryBg, palette.sheetButtonSecondaryText, palette.sheetBorder)
        }
        allowPermanentlyButton?.let {
            styleDecisionButton(it, palette.sheetWarningBg, palette.sheetWarningText, palette.sheetBorder)
        }
        denyButton?.let {
            styleDecisionButton(it, palette.statusErrorBg, palette.statusErrorText, palette.sheetBorder)
        }
    }

    fun dismiss() {
        requestGeneration.incrementAndGet()
        val dialog = activeDialog
        activeDialog = null
        lastShownKey = null
        dialog?.dismiss()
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

    private fun styleRiskBadge(badge: TextView, riskUpper: String, palette: AndroidChromePalette) {
        val (bgColor, fgColor) = when (riskUpper) {
            "CRITICAL" -> palette.riskCriticalBg to palette.riskBadgeText
            "HIGH" -> palette.crimsonStopBg to palette.riskBadgeText
            "MEDIUM" -> palette.riskMediumBg to palette.riskBadgeText
            else -> palette.humanAccent to palette.humanOnAccent
        }
        badge.setTextColor(fgColor)
        badge.background = GradientDrawable().apply {
            setColor(bgColor)
            cornerRadius = dp(12).toFloat()
        }
    }

    private fun styleNoteBox(noteBox: TextView, palette: AndroidChromePalette) {
        noteBox.setTextColor(palette.inkPrimary)
        noteBox.background = GradientDrawable().apply {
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

    private fun styleDecisionButton(btn: Button, bgColor: Int, fgColor: Int, borderColor: Int?) {
        btn.setTextColor(fgColor)
        btn.background = GradientDrawable().apply {
            setColor(bgColor)
            if (borderColor != null) {
                setStroke(dp(1), borderColor)
            }
            cornerRadius = dp(10).toFloat()
        }
    }

    private fun makeFieldLabel(title: String, value: String, palette: AndroidChromePalette): TextView =
        TextView(activity).apply {
            text = "$title: $value"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTextColor(palette.inkPrimary)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dp(8)
            }
            contentDescription = "$title: $value"
        }

    private fun makeDecisionButton(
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
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
        setTypeface(Typeface.DEFAULT_BOLD)
        styleDecisionButton(this, bgColor, fgColor, borderColor)
        contentDescription = desc
        layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT
        ).apply {
            topMargin = dp(8)
        }
        setOnClickListener { onClick() }
    }

    private fun dp(value: Int): Int =
        TypedValue.applyDimension(
            TypedValue.COMPLEX_UNIT_DIP,
            value.toFloat(),
            activity.resources.displayMetrics
        ).toInt()

    companion object {
        fun parsePendingPrompt(rawJson: String): PendingPreAuthPrompt? {
            return try {
                val root = JSONObject(rawJson)
                if (!root.optBoolean("has_pending", false)) return null
                val pending = root.optJSONObject("pending") ?: return null
                val origin = pending.optString("origin", "").trim()
                val actionKind = pending.optString("action_kind", "").trim()
                if (origin.isEmpty() || actionKind.isEmpty()) return null
                val riskLevel = pending.optString("risk_level", "High")
                val agentMessage = if (root.isNull("agent_message")) {
                    null
                } else {
                    root.optString("agent_message", "").takeIf { it.isNotBlank() }
                }
                PendingPreAuthPrompt(origin, actionKind, riskLevel, agentMessage)
            } catch (_: Exception) {
                null
            }
        }
    }
}
