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
 * Native Android Live AI Inspector & Rollback controller.
 *
 * Renders either inside a phone modal sheet or embedded inside [ResponsiveLayoutCoordinator]'s
 * docked tablet split-pane rail. Enforces mandatory non-empty human rollback reasons (fail-closed)
 * and keeps crimson Emergency Stop always reachable.
 */
internal class AiInspectorSheetController(
    private val activity: Activity,
    private val bridge: BrowserBridge,
    private val ffiExecutor: ExecutorService,
    private val onEmergencyStop: () -> Unit,
    private val onStatusFeedback: (String) -> Unit,
    initialPalette: AndroidChromePalette = AndroidChromePalette.LIGHT
) {
    private val requestGeneration = AtomicLong(0L)
    private var currentPalette: AndroidChromePalette = initialPalette
    private var lastValidationIsError: Boolean = true

    internal var activeDialog: AlertDialog? = null
        private set

    internal lateinit var rootView: LinearLayout
        private set
    private lateinit var headingView: TextView
    private lateinit var rollbackHeaderView: TextView
    private lateinit var checkpointsHeaderView: TextView
    private lateinit var activityHeaderView: TextView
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
            text = "Live AI Inspector"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 16f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(palette.inkPrimary)
        }
        root.addView(headingView)

        statusBanner = TextView(activity).apply {
            text = "Status: Loading..."
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            setPadding(dp(10), dp(8), dp(10), dp(8))
            layoutParams = matchWrap(topMarginDp = 8)
        }
        styleStatusBanner(statusBanner, palette)
        root.addView(statusBanner)

        // Pause / Resume + Emergency Stop row
        val controlRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = matchWrap(topMarginDp = 8)
        }
        pauseResumeButton = makeButton(
            label = "Pause AI",
            bgColor = palette.humanAccent,
            fgColor = palette.humanOnAccent,
            borderColor = null,
            desc = "Pause or resume the AI agent"
        ) {
            val currentlyPaused = isPaused
            val reason = rollbackReasonInput.text?.toString()?.trim().takeUnless { it.isNullOrEmpty() }
                ?: "Paused from Android AI Inspector"
            val gen = requestGeneration.incrementAndGet()
            val scheduled = runOnFfiThread {
                val res = if (currentlyPaused) {
                    bridge.aiInspectorResume()
                } else {
                    bridge.aiInspectorPause(reason)
                }
                postToUi {
                    if (requestGeneration.get() != gen) return@postToUi
                    if (res != null) {
                        showFeedback(if (currentlyPaused) "AI agent resumed." else "AI agent paused.")
                        refresh()
                    } else {
                        showError(
                            if (currentlyPaused) "Could not resume the AI agent."
                            else "Could not pause the AI agent."
                        )
                    }
                }
            }
            if (!scheduled) {
                showError(
                    if (currentlyPaused) "Could not resume the AI agent."
                    else "Could not pause the AI agent."
                )
            }
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        emergencyStopButton = makeButton(
            label = "Stop AI",
            bgColor = palette.crimsonStopBg,
            fgColor = palette.riskBadgeText,
            borderColor = null,
            desc = "Emergency Stop AI immediately"
        ) {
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
            setPadding(dp(10), dp(8), dp(10), dp(8))
            contentDescription = "Steering instruction for the AI agent"
            layoutParams = matchWrap(topMarginDp = 10)
        }
        styleInput(directiveInput, palette)
        root.addView(directiveInput)

        sendDirectiveButton = makeButton(
            label = "Send Directive",
            bgColor = palette.humanAccent,
            fgColor = palette.humanOnAccent,
            borderColor = null,
            desc = "Send instruction to AI agent"
        ) {
            val directive = directiveInput.text?.toString()?.trim().orEmpty()
            if (directive.isEmpty()) {
                showError("Please enter an instruction before sending.")
                return@makeButton
            }
            val gen = requestGeneration.incrementAndGet()
            val scheduled = runOnFfiThread {
                val res = bridge.aiInspectorInjectDirective(directive)
                postToUi {
                    if (requestGeneration.get() != gen) return@postToUi
                    if (res != null) {
                        directiveInput.setText("")
                        showFeedback("Instruction sent to AI agent.")
                        refresh()
                    } else {
                        showError("Could not send instruction to AI agent.")
                    }
                }
            }
            if (!scheduled) {
                showError("Could not send instruction to AI agent.")
            }
        }.apply {
            layoutParams = matchWrap(topMarginDp = 6)
        }
        root.addView(sendDirectiveButton)

        // Rollback section with mandatory reason (fail-closed)
        rollbackHeaderView = TextView(activity).apply {
            text = "Rollback & Checkpoints"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(palette.inkPrimary)
            layoutParams = matchWrap(topMarginDp = 12)
        }
        root.addView(rollbackHeaderView)

        rollbackReasonInput = EditText(activity).apply {
            hint = "Rollback reason (required)"
            minHeight = dp(48)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setPadding(dp(10), dp(8), dp(10), dp(8))
            contentDescription = "Mandatory human reason for rolling back AI actions"
            layoutParams = matchWrap(topMarginDp = 6)
        }
        styleInput(rollbackReasonInput, palette)
        root.addView(rollbackReasonInput)

        val stepsRow = LinearLayout(activity).apply {
            orientation = LinearLayout.HORIZONTAL
            isBaselineAligned = false
            gravity = Gravity.CENTER_VERTICAL
            layoutParams = matchWrap(topMarginDp = 6)
        }
        rollbackStepsInput = EditText(activity).apply {
            setText("2")
            inputType = InputType.TYPE_CLASS_NUMBER
            minHeight = dp(48)
            minWidth = dp(56)
            setPadding(dp(8), dp(6), dp(8), dp(6))
            contentDescription = "Number of agent steps to roll back"
        }
        styleInput(rollbackStepsInput, palette)
        rollbackOneStepButton = makeButton(
            label = "Undo 1 Step",
            bgColor = palette.sheetButtonSecondaryBg,
            fgColor = palette.sheetButtonSecondaryText,
            borderColor = palette.sheetBorder,
            desc = "Roll back 1 AI step"
        ) {
            performRollbackSteps(1)
        }.apply {
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6)
            }
        }
        rollbackNStepsButton = makeButton(
            label = "Undo N",
            bgColor = palette.sheetButtonSecondaryBg,
            fgColor = palette.sheetButtonSecondaryText,
            borderColor = palette.sheetBorder,
            desc = "Roll back N AI steps"
        ) {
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
            setTextColor(palette.statusErrorText)
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            visibility = View.GONE
            layoutParams = matchWrap(topMarginDp = 6)
        }
        root.addView(validationMessageView)

        checkpointsHeaderView = TextView(activity).apply {
            text = "Saved Checkpoints"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(palette.inkMuted)
            layoutParams = matchWrap(topMarginDp = 10)
        }
        root.addView(checkpointsHeaderView)
        checkpointListContainer = LinearLayout(activity).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = matchWrap(topMarginDp = 4)
        }
        root.addView(checkpointListContainer)

        activityHeaderView = TextView(activity).apply {
            text = "Live Activity Stream"
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(palette.inkMuted)
            layoutParams = matchWrap(topMarginDp = 10)
        }
        root.addView(activityHeaderView)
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
        if (!::rootView.isInitialized) return
        rootView.setBackgroundColor(palette.sheetSurface)
        (rootView.parent as? View)?.setBackgroundColor(palette.sheetSurface)
        headingView.setTextColor(palette.inkPrimary)
        rollbackHeaderView.setTextColor(palette.inkPrimary)
        checkpointsHeaderView.setTextColor(palette.inkMuted)
        activityHeaderView.setTextColor(palette.inkMuted)
        styleStatusBanner(statusBanner, palette)
        styleButton(pauseResumeButton, palette.humanAccent, palette.humanOnAccent, borderColor = null)
        styleButton(emergencyStopButton, palette.crimsonStopBg, palette.riskBadgeText, borderColor = null)
        styleButton(sendDirectiveButton, palette.humanAccent, palette.humanOnAccent, borderColor = null)
        styleButton(rollbackOneStepButton, palette.sheetButtonSecondaryBg, palette.sheetButtonSecondaryText, palette.sheetBorder)
        styleButton(rollbackNStepsButton, palette.sheetButtonSecondaryBg, palette.sheetButtonSecondaryText, palette.sheetBorder)
        styleInput(directiveInput, palette)
        styleInput(rollbackReasonInput, palette)
        styleInput(rollbackStepsInput, palette)
        validationMessageView.setTextColor(
            if (lastValidationIsError) palette.statusErrorText else palette.statusSuccessText
        )
        restyleDynamicTree(checkpointListContainer, palette)
        restyleDynamicTree(activityListContainer, palette)
    }

    fun refresh() {
        if (!::statusBanner.isInitialized) return
        val gen = requestGeneration.incrementAndGet()
        statusBanner.text = "Status: Loading..."
        val scheduled = runOnFfiThread {
            val raw = bridge.aiInspectorSnapshotJson()
            postToUi {
                if (requestGeneration.get() != gen) return@postToUi
                applySnapshotResult(raw)
            }
        }
        if (!scheduled) {
            statusBanner.text = "Status: Browser session not active."
        }
    }

    private fun applySnapshotResult(raw: String?) {
        val palette = currentPalette
        if (raw == null) {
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
                        tag = ROLE_BODY
                        text = "#$cpId — $label"
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
                        setTextColor(palette.inkPrimary)
                        layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
                    }
                    val restoreBtn = makeButton(
                        label = "Restore",
                        bgColor = palette.statusInfoBg,
                        fgColor = palette.statusInfoText,
                        borderColor = palette.sheetBorder,
                        desc = "Restore checkpoint $cpId"
                    ) {
                        performRestoreCheckpoint(cpId)
                    }.apply {
                        tag = ROLE_INFO_BUTTON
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
                        tag = ROLE_BODY
                        text = "• $summary"
                        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
                        setTextColor(palette.inkPrimary)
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
        val gen = requestGeneration.incrementAndGet()
        val scheduled = runOnFfiThread {
            val res = bridge.rollbackAgentSteps(steps, reason)
            postToUi {
                if (requestGeneration.get() != gen) return@postToUi
                if (res != null) {
                    rollbackReasonInput.setText("")
                    showFeedback("Rolled back $steps AI step(s).")
                    refresh()
                } else {
                    showError("Could not roll back $steps step(s). Check available checkpoints.")
                }
            }
        }
        if (!scheduled) {
            showError("Could not roll back $steps step(s). Check available checkpoints.")
        }
    }

    private fun performRestoreCheckpoint(checkpointId: Long) {
        val reason = rollbackReasonInput.text?.toString()?.trim().orEmpty()
        if (reason.isEmpty()) {
            showError("A reason is required before restoring a checkpoint.")
            return
        }
        val gen = requestGeneration.incrementAndGet()
        val scheduled = runOnFfiThread {
            val res = bridge.restoreCheckpoint(checkpointId, reason)
            postToUi {
                if (requestGeneration.get() != gen) return@postToUi
                if (res != null) {
                    rollbackReasonInput.setText("")
                    showFeedback("Restored checkpoint #$checkpointId.")
                    refresh()
                } else {
                    showError("Could not restore checkpoint #$checkpointId.")
                }
            }
        }
        if (!scheduled) {
            showError("Could not restore checkpoint #$checkpointId.")
        }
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
            ROLE_INFO_BUTTON -> (view as? Button)?.let {
                styleButton(it, palette.statusInfoBg, palette.statusInfoText, palette.sheetBorder)
            }
        }
        if (view is ViewGroup) {
            for (i in 0 until view.childCount) {
                restyleDynamicTree(view.getChildAt(i), palette)
            }
        }
    }

    private fun styleStatusBanner(banner: TextView, palette: AndroidChromePalette) {
        banner.setTextColor(palette.inkPrimary)
        banner.background = GradientDrawable().apply {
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

    private fun showError(msg: String) {
        lastValidationIsError = true
        validationMessageView.text = msg
        validationMessageView.setTextColor(currentPalette.statusErrorText)
        validationMessageView.visibility = View.VISIBLE
    }

    private fun showFeedback(msg: String) {
        lastValidationIsError = false
        validationMessageView.text = msg
        validationMessageView.setTextColor(currentPalette.statusSuccessText)
        validationMessageView.visibility = View.VISIBLE
        onStatusFeedback(msg)
    }

    private fun makeEmptyRow(msg: String): TextView = TextView(activity).apply {
        tag = ROLE_EMPTY
        text = msg
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        setTextColor(currentPalette.inkMuted)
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
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f)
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
        private const val ROLE_BODY = "ai_inspector_body"
        private const val ROLE_EMPTY = "ai_inspector_empty"
        private const val ROLE_INFO_BUTTON = "ai_inspector_info_button"
    }
}
