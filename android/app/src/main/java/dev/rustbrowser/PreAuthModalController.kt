package dev.rustbrowser

import android.app.Activity
import android.app.AlertDialog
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
import android.widget.ScrollView
import android.widget.TextView
import org.json.JSONObject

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
    private val onDecisionSubmitted: (String) -> Unit
) {
    internal data class PendingPreAuthPrompt(
        val origin: String,
        val actionKind: String,
        val riskLevel: String,
        val agentMessage: String?
    )

    internal var activeDialog: AlertDialog? = null
        private set
    internal var lastShownKey: String? = null
        private set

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
        val raw = bridge.pendingPreAuthJson() ?: return false
        return showIfPending(parsePendingPrompt(raw))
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

        val container = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(18), dp(20), dp(18))
            setBackgroundColor(Color.WHITE)
        }

        // Header row: Title + Risk Pill Badge
        val headerRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            )
        }
        val titleView = TextView(activity).apply {
            text = "Pre-Authorization Required"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 18f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(Color.parseColor("#0F172A"))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            contentDescription = "Pre-Authorization Required dialog"
        }
        val riskUpper = prompt.riskLevel.trim().uppercase().ifEmpty { "HIGH" }
        val badgeColor = when (riskUpper) {
            "CRITICAL" -> Color.parseColor("#991B1B")
            "HIGH" -> Color.parseColor("#DC2626")
            "MEDIUM" -> Color.parseColor("#D97706")
            else -> Color.parseColor("#2563EB")
        }
        val badge = TextView(activity).apply {
            text = "$riskUpper RISK"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 11f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(Color.WHITE)
            setPadding(dp(10), dp(4), dp(10), dp(4))
            background = GradientDrawable().apply {
                setColor(badgeColor)
                cornerRadius = dp(12).toFloat()
            }
            contentDescription = "Risk level: $riskUpper risk"
        }
        riskBadgeView = badge
        headerRow.addView(titleView)
        headerRow.addView(badge)
        container.addView(headerRow)

        // Origin & Action details
        container.addView(makeFieldLabel("Origin", prompt.origin))
        container.addView(makeFieldLabel("Action", prompt.actionKind))

        // Agent Note callout box
        val noteText = prompt.agentMessage?.takeIf { it.isNotBlank() }
            ?: "The AI agent is requesting permission to perform this action on your behalf."
        val noteBox = TextView(activity).apply {
            text = "Agent Note: $noteText"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTextColor(Color.parseColor("#1E293B"))
            setPadding(dp(12), dp(10), dp(12), dp(10))
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#F1F5F9"))
                setStroke(dp(1), Color.parseColor("#CBD5E1"))
                cornerRadius = dp(8).toFloat()
            }
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dp(10)
            }
            contentDescription = "Agent note: $noteText"
        }
        container.addView(noteBox)

        // Optional human message to agent
        val msgEdit = EditText(activity).apply {
            hint = "Message to Agent (optional)"
            minHeight = dp(48)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            contentDescription = "Optional message to send back to the AI agent"
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT
            ).apply {
                topMargin = dp(12)
            }
        }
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
            setTextColor(Color.parseColor("#334155"))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        val countEdit = EditText(activity).apply {
            setText("3")
            inputType = InputType.TYPE_CLASS_NUMBER
            minHeight = dp(48)
            minWidth = dp(64)
            gravity = Gravity.CENTER
            contentDescription = "Number of allowed times"
        }
        allowTimesInput = countEdit
        countRow.addView(countLabel)
        countRow.addView(countEdit)
        container.addView(countRow)

        val statusView = TextView(activity).apply {
            text = ""
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(Color.parseColor("#B91C1C"))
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
            val result = bridge.submitPreAuthDecisionWithMessage(
                origin = prompt.origin,
                actionKind = prompt.actionKind,
                decision = decisionCode,
                allowTimesCount = count,
                maxRiskLevel = maxRiskCode,
                rationale = "User selected $label in Android pre-authorization dialog",
                humanMessage = message
            )
            if (result != null) {
                dismiss()
                onDecisionSubmitted("Permission updated: $label for ${prompt.origin}")
            } else {
                statusView.text = "Could not record your decision. Please try again."
                statusView.visibility = View.VISIBLE
            }
        }

        // Five stacked >=48dp decision buttons
        val btnAllowOnce = makeDecisionButton(
            label = "Allow Once",
            bgColor = Color.parseColor("#2563EB"),
            fgColor = Color.WHITE,
            desc = "Allow this action one time only"
        ) { submitDecision(BrowserFfiBridge.PREAUTH_ALLOW_ONCE, "Allow Once") }
        allowOnceButton = btnAllowOnce
        container.addView(btnAllowOnce)

        val btnAllowTimes = makeDecisionButton(
            label = "Allow N Times",
            bgColor = Color.parseColor("#E2E8F0"),
            fgColor = Color.parseColor("#0F172A"),
            desc = "Allow this action a specified number of times"
        ) { submitDecision(BrowserFfiBridge.PREAUTH_ALLOW_TIMES, "Allow N Times") }
        allowTimesButton = btnAllowTimes
        container.addView(btnAllowTimes)

        val btnAllowSession = makeDecisionButton(
            label = "Allow for Session",
            bgColor = Color.parseColor("#E2E8F0"),
            fgColor = Color.parseColor("#0F172A"),
            desc = "Allow this action for the current browsing session"
        ) { submitDecision(BrowserFfiBridge.PREAUTH_ALLOW_FOR_SESSION, "Allow for Session") }
        allowSessionButton = btnAllowSession
        container.addView(btnAllowSession)

        val btnAllowPerm = makeDecisionButton(
            label = "Allow Permanently",
            bgColor = Color.parseColor("#FEF3C7"),
            fgColor = Color.parseColor("#92400E"),
            desc = "Always allow this action on this site until revoked"
        ) { submitDecision(BrowserFfiBridge.PREAUTH_ALLOW_PERMANENTLY, "Allow Permanently") }
        allowPermanentlyButton = btnAllowPerm
        container.addView(btnAllowPerm)

        val btnDeny = makeDecisionButton(
            label = "Deny",
            bgColor = Color.parseColor("#FEE2E2"),
            fgColor = Color.parseColor("#B91C1C"),
            desc = "Deny this action and keep the AI paused"
        ) { submitDecision(BrowserFfiBridge.PREAUTH_DENY, "Deny") }
        denyButton = btnDeny
        container.addView(btnDeny)

        val scroll = ScrollView(activity).apply {
            addView(container)
        }
        val dialog = AlertDialog.Builder(activity)
            .setView(scroll)
            .setCancelable(false)
            .create()
        activeDialog = dialog
        dialog.show()
    }

    fun dismiss() {
        activeDialog?.dismiss()
        activeDialog = null
        lastShownKey = null
    }

    private fun makeFieldLabel(title: String, value: String): TextView = TextView(activity).apply {
        text = "$title: $value"
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
        setTextColor(Color.parseColor("#1E293B"))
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
        desc: String,
        onClick: () -> Unit
    ): Button = Button(activity).apply {
        text = label
        isAllCaps = false
        minHeight = dp(48)
        minimumHeight = dp(48)
        setTextColor(fgColor)
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
        setTypeface(Typeface.DEFAULT_BOLD)
        background = GradientDrawable().apply {
            setColor(bgColor)
            cornerRadius = dp(10).toFloat()
        }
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
