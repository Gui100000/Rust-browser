package dev.rustbrowser

import android.app.Activity
import android.app.AlertDialog
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.InputType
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
 * Native Android Live AI Inspector & Rollback controller.
 *
 * Renders either inside a phone modal sheet or embedded inside [ResponsiveLayoutCoordinator]'s
 * docked tablet split-pane rail. Enforces mandatory non-empty human rollback reasons (fail-closed)
 * and keeps crimson Emergency Stop always reachable.
 */
internal class AiInspectorSheetController(
    private val activity: Activity,
    private val bridge: BrowserBridge,
    private val onEmergencyStop: () -> Unit,
    private val onStatusFeedback: (String) -> Unit
) {
    internal var activeDialog: AlertDialog? = null
        private set

    internal lateinit var rootView: LinearLayout
        private set
    internal lateinit var statusBanner: TextView
        private set
    internal lateinit var pauseResumeButton: Button
        private set
    internal lateinit var directiveInput: EditText
        private set
    internal lateinit var sendDirectiveButton: Button
        private set
    internal lateinit var rollbackReasonInput: EditText
        private set
    internal lateinit var rollbackStepsInput: EditText
        private set
    internal lateinit var rollbackOneStepButton: Button
        private set
    internal lateinit var rollbackNStepsButton: Button
        private set
    internal lateinit var validationMessageView: TextView
        private set
    internal lateinit var emergencyStopButton: Button
        private set
    internal lateinit var activityListContainer: LinearLayout
        private set
    internal lateinit var checkpointListContainer: LinearLayout
        private set

    private var isPaused: Boolean = false

    fun buildPanelView(): View {
        val root = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(12), dp(12), dp(12), dp(12))
            setBackgroundColor(Color.parseColor("#F8FAFC"))
        }
        rootView = root

        val heading = TextView(activity).apply {
            text = "Live AI Inspector"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(Color.parseColor("#0F172A"))
        }
        root.addView(heading)

        statusBanner = TextView(activity).apply {
            text = "Status: Ready"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTextColor(Color.parseColor("#1E293B"))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            setPadding(dp(10), dp(8), dp(10), dp(8))
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#E2E8F0"))
                cornerRadius = dp(8).toFloat()
            }
            layoutParams = matchWrap(topMarginDp = 8)
        }
        root.addView(statusBanner)

        // Pause / Resume + Emergency Stop row
        val controlRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = matchWrap(topMarginDp = 8)
        }
        pauseResumeButton = makeButton("Pause AI", "#2563EB", "#FFFFFF", "Pause or resume the AI agent") {
            if (isPaused) {
                val res = bridge.aiInspectorResume()
                if (res != null) {
                    showFeedback("AI agent resumed.")
                    refresh()
                } else {
                    showError("Could not resume the AI agent.")
                }
            } else {
                val reason = rollbackReasonInput.text?.toString()?.trim().takeUnless { it.isNullOrEmpty() }
                    ?: "Paused from Android AI Inspector"
                val res = bridge.aiInspectorPause(reason)
                if (res != null) {
                    showFeedback("AI agent paused.")
                    refresh()
                } else {
                    showError("Could not pause the AI agent.")
                }
            }
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        emergencyStopButton = makeButton("Stop AI", "#DC2626", "#FFFFFF", "Emergency Stop AI immediately") {
            onEmergencyStop()
            showFeedback("Emergency Stop triggered. AI actions halted.")
            refresh()
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }
        controlRow.addView(pauseResumeButton)
        controlRow.addView(emergencyStopButton)
        root.addView(controlRow)

        // Steering directive input
        directiveInput = EditText(activity).apply {
            hint = "Send steering instruction to AI..."
            minHeight = dp(48)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            contentDescription = "Steering instruction for the AI agent"
            layoutParams = matchWrap(topMarginDp = 10)
        }
        root.addView(directiveInput)

        sendDirectiveButton = makeButton("Send Directive", "#0F172A", "#FFFFFF", "Send instruction to AI agent") {
            val directive = directiveInput.text?.toString()?.trim().orEmpty()
            if (directive.isEmpty()) {
                showError("Please enter an instruction before sending.")
                return@makeButton
            }
            val res = bridge.aiInspectorInjectDirective(directive)
            if (res != null) {
                directiveInput.setText("")
                showFeedback("Instruction sent to AI agent.")
                refresh()
            } else {
                showError("Could not send instruction to AI agent.")
            }
        }.apply {
            layoutParams = matchWrap(topMarginDp = 6)
        }
        root.addView(sendDirectiveButton)

        // Rollback section with mandatory reason (fail-closed)
        val rollbackHeader = TextView(activity).apply {
            text = "Rollback & Checkpoints"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(Color.parseColor("#0F172A"))
            layoutParams = matchWrap(topMarginDp = 12)
        }
        root.addView(rollbackHeader)

        rollbackReasonInput = EditText(activity).apply {
            hint = "Rollback reason (required)"
            minHeight = dp(48)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            contentDescription = "Mandatory human reason for rolling back AI actions"
            layoutParams = matchWrap(topMarginDp = 6)
        }
        root.addView(rollbackReasonInput)

        val stepsRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            isBaselineAligned = false
            gravity = android.view.Gravity.CENTER_VERTICAL
            layoutParams = matchWrap(topMarginDp = 6)
        }
        rollbackStepsInput = EditText(activity).apply {
            setText("2")
            inputType = InputType.TYPE_CLASS_NUMBER
            minHeight = dp(48)
            minWidth = dp(56)
            contentDescription = "Number of agent steps to roll back"
        }
        rollbackOneStepButton = makeButton("Undo 1 Step", "#E2E8F0", "#0F172A", "Roll back 1 AI step") {
            performRollbackSteps(1)
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        rollbackNStepsButton = makeButton("Undo N", "#E2E8F0", "#0F172A", "Roll back N AI steps") {
            val steps = rollbackStepsInput.text?.toString()?.trim()?.toIntOrNull() ?: 0
            if (steps <= 0) {
                showError("Enter a step count of 1 or more.")
                return@makeButton
            }
            performRollbackSteps(steps)
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginStart = dp(6)
            }
        }
        stepsRow.addView(rollbackOneStepButton)
        stepsRow.addView(rollbackStepsInput)
        stepsRow.addView(rollbackNStepsButton)
        root.addView(stepsRow)

        validationMessageView = TextView(activity).apply {
            text = ""
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
            setTextColor(Color.parseColor("#B91C1C"))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            visibility = View.GONE
            layoutParams = matchWrap(topMarginDp = 6)
        }
        root.addView(validationMessageView)

        val cpLabel = TextView(activity).apply {
            text = "Saved Checkpoints"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(Color.parseColor("#334155"))
            layoutParams = matchWrap(topMarginDp = 10)
        }
        root.addView(cpLabel)
        checkpointListContainer = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = matchWrap(topMarginDp = 4)
        }
        root.addView(checkpointListContainer)

        val actLabel = TextView(activity).apply {
            text = "Live Activity Stream"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(Color.parseColor("#334155"))
            layoutParams = matchWrap(topMarginDp = 10)
        }
        root.addView(actLabel)
        activityListContainer = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = matchWrap(topMarginDp = 4)
        }
        root.addView(activityListContainer)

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
        if (!::statusBanner.isInitialized) return
        val raw = bridge.aiInspectorSnapshotJson() ?: run {
            statusBanner.text = "Status: Browser session not active."
            return
        }
        try {
            val obj = JSONObject(raw)
            isPaused = obj.optBoolean("is_paused", false)
            val stopped = obj.optBoolean("emergency_stop_triggered", false)
            val stateText = when {
                stopped -> "Stopped (Emergency Stop active)"
                isPaused -> "Paused by user"
                else -> "Active"
            }
            statusBanner.text = "AI Status: $stateText"
            pauseResumeButton.text = if (isPaused) "Resume AI" else "Pause AI"

            checkpointListContainer.removeAllViews()
            val checkpoints = obj.optJSONArray("checkpoints")
            if (checkpoints == null || checkpoints.length() == 0) {
                checkpointListContainer.addView(makeEmptyRow("No checkpoints recorded yet."))
            } else {
                for (i in 0 until checkpoints.length()) {
                    val cp = checkpoints.getJSONObject(i)
                    val cpId = cp.optLong("checkpoint_id", cp.optLong("id", i.toLong()))
                    val label = cp.optString("label", "Checkpoint #$cpId")
                    val row = LinearLayout(activity).apply {
                        orientation = LinearLayout.HORIZONTAL
                        layoutParams = matchWrap(topMarginDp = 4)
                    }
                    val text = TextView(activity).apply {
                        text = "#$cpId — $label"
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                        setTextColor(Color.parseColor("#1E293B"))
                        layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                    }
                    val restoreBtn = makeButton("Restore", "#DBEAFE", "#1D4ED8", "Restore checkpoint $cpId") {
                        performRestoreCheckpoint(cpId)
                    }
                    row.addView(text)
                    row.addView(restoreBtn)
                    checkpointListContainer.addView(row)
                }
            }

            activityListContainer.removeAllViews()
            val stream = obj.optJSONArray("activity_stream")
            if (stream == null || stream.length() == 0) {
                activityListContainer.addView(makeEmptyRow("No recent AI activity."))
            } else {
                for (i in 0 until stream.length()) {
                    val item = stream.opt(i)
                    val summary = when (item) {
                        is JSONObject -> item.optString("summary", item.optString("description", item.toString()))
                        else -> item?.toString().orEmpty()
                    }
                    val row = TextView(activity).apply {
                        text = "• $summary"
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                        setTextColor(Color.parseColor("#334155"))
                        layoutParams = matchWrap(topMarginDp = 3)
                    }
                    activityListContainer.addView(row)
                }
            }
        } catch (_: Exception) {
            statusBanner.text = "Status: Unable to read AI inspector snapshot."
        }
    }

    private fun performRollbackSteps(steps: Int) {
        val reason = rollbackReasonInput.text?.toString()?.trim().orEmpty()
        if (reason.isEmpty()) {
            showError("A reason is required before rolling back AI actions.")
            return
        }
        val res = bridge.rollbackAgentSteps(steps, reason)
        if (res != null) {
            rollbackReasonInput.setText("")
            showFeedback("Rolled back $steps AI step(s).")
            refresh()
        } else {
            showError("Could not roll back $steps step(s). Check available checkpoints.")
        }
    }

    private fun performRestoreCheckpoint(checkpointId: Long) {
        val reason = rollbackReasonInput.text?.toString()?.trim().orEmpty()
        if (reason.isEmpty()) {
            showError("A reason is required before restoring a checkpoint.")
            return
        }
        val res = bridge.restoreCheckpoint(checkpointId, reason)
        if (res != null) {
            rollbackReasonInput.setText("")
            showFeedback("Restored checkpoint #$checkpointId.")
            refresh()
        } else {
            showError("Could not restore checkpoint #$checkpointId.")
        }
    }

    private fun showError(msg: String) {
        validationMessageView.text = msg
        validationMessageView.setTextColor(Color.parseColor("#B91C1C"))
        validationMessageView.visibility = View.VISIBLE
    }

    private fun showFeedback(msg: String) {
        validationMessageView.text = msg
        validationMessageView.setTextColor(Color.parseColor("#15803D"))
        validationMessageView.visibility = View.VISIBLE
        onStatusFeedback(msg)
    }

    private fun makeEmptyRow(msg: String): TextView = TextView(activity).apply {
        text = msg
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTextColor(Color.parseColor("#64748B"))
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
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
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
