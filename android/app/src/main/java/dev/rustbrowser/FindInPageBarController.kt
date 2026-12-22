package dev.rustbrowser

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.Editable
import android.text.InputFilter
import android.text.InputType
import android.text.TextWatcher
import android.view.Gravity
import android.view.KeyEvent
import android.view.View
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.Button
import android.widget.EditText
import android.widget.HorizontalScrollView
import android.widget.LinearLayout
import android.widget.TextView
import org.json.JSONObject
import kotlin.math.roundToInt

internal data class FindInPageUiState(
    val open: Boolean = false,
    val query: String = "",
    val caseSensitive: Boolean = false,
    val activeMatchIndex: Int? = null,
    val totalMatches: Int = 0,
    val truncated: Boolean = false,
    val counterLabel: String = "0/0",
    val announcement: String = ""
)

internal fun parseFindInPageJson(json: String?): FindInPageUiState? {
    if (json.isNullOrBlank()) return null
    return try {
        val obj = JSONObject(json)
        val open = if (obj.has("is_open")) {
            obj.optBoolean("is_open", false)
        } else {
            obj.optBoolean("open", false)
        }
        val query = obj.optString("query", "")
        val caseSensitive = obj.optBoolean("case_sensitive", false)
        val activeMatchIndex = if (obj.isNull("active_match_index")) {
            null
        } else {
            obj.optInt("active_match_index", -1).takeIf { it >= 0 }
        }
        val totalMatches = obj.optInt("total_matches", 0).coerceAtLeast(0)
        val truncated = obj.optBoolean("truncated", false)
        val counterLabel = obj.optString("counter_label", if (totalMatches == 0) "0/0" else "1/$totalMatches")
        val announcement = obj.optString("announcement", "")
        FindInPageUiState(
            open = open,
            query = query,
            caseSensitive = caseSensitive,
            activeMatchIndex = activeMatchIndex,
            totalMatches = totalMatches,
            truncated = truncated,
            counterLabel = counterLabel,
            announcement = announcement
        )
    } catch (_: Throwable) {
        null
    }
}

/**
 * Collapsible Android Find-in-Page strip controller (`>=48dp` WCAG 2.2 AA touch targets,
 * TalkBack polite live-region counter announcements, and hardware keyboard `Enter`/`Escape` support).
 */
internal class FindInPageBarController(
    private val context: Context,
    private val onQueryChanged: (query: String, caseSensitive: Boolean) -> Unit,
    private val onStepMatch: (forward: Boolean) -> Unit,
    private val onCloseRequested: () -> Unit
) {
    companion object {
        private const val MAX_QUERY_CHARS = 512
        private const val MIN_TOUCH_TARGET_DP = 48
    }

    private var suppressWatcher: Boolean = false
    private var currentState: FindInPageUiState = FindInPageUiState()
    private var lastPalette: AndroidChromePalette = AndroidChromePalette.forTheme(
        isNightMode = false,
        isHighContrast = false
    )

    val containerView: LinearLayout
    val queryInput: EditText
    val counterView: TextView
    val caseToggleButton: Button
    val prevButton: Button
    val nextButton: Button
    val closeButton: Button

    val isVisible: Boolean
        get() = containerView.visibility == View.VISIBLE

    val caseSensitive: Boolean
        get() = currentState.caseSensitive

    init {
        val density = context.resources.displayMetrics.density.coerceAtLeast(1f)
        val touchMinPx = (MIN_TOUCH_TARGET_DP * density).roundToInt()

        containerView = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            minimumHeight = touchMinPx
            setPadding(dp(8, density), dp(4, density), dp(8, density), dp(4, density))
            visibility = View.GONE
        }

        queryInput = EditText(context).apply {
            hint = "Find in page"
            contentDescription = "Find in page query"
            isSingleLine = true
            maxLines = 1
            textSize = 14f
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            imeOptions = EditorInfo.IME_ACTION_SEARCH or EditorInfo.IME_FLAG_NO_EXTRACT_UI
            minHeight = touchMinPx
            filters = arrayOf(InputFilter.LengthFilter(MAX_QUERY_CHARS))
            setPadding(dp(12, density), dp(8, density), dp(12, density), dp(8, density))
            setOnEditorActionListener { _, actionId, event ->
                val isEnter = actionId == EditorInfo.IME_ACTION_SEARCH ||
                    actionId == EditorInfo.IME_ACTION_DONE ||
                    (event != null && event.action == KeyEvent.ACTION_DOWN && event.keyCode == KeyEvent.KEYCODE_ENTER)
                if (isEnter) {
                    val shift = event?.isShiftPressed == true
                    onStepMatch(!shift)
                    true
                } else {
                    false
                }
            }
            setOnKeyListener { _, keyCode, event ->
                if (event.action == KeyEvent.ACTION_DOWN && keyCode == KeyEvent.KEYCODE_ESCAPE) {
                    onCloseRequested()
                    true
                } else {
                    false
                }
            }
            addTextChangedListener(object : TextWatcher {
                override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) = Unit
                override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) = Unit
                override fun afterTextChanged(s: Editable?) {
                    if (suppressWatcher) return
                    val q = s?.toString().orEmpty()
                    currentState = currentState.copy(open = true, query = q)
                    onQueryChanged(q, currentState.caseSensitive)
                }
            })
        }

        counterView = TextView(context).apply {
            text = "0/0"
            textSize = 12f
            typeface = Typeface.create("sans-serif-medium", Typeface.NORMAL)
            gravity = Gravity.CENTER
            minHeight = touchMinPx
            setPadding(dp(6, density), dp(4, density), dp(6, density), dp(4, density))
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            contentDescription = "Find in page matches: 0 of 0"
        }

        caseToggleButton = makeBarButton("Aa", "Match case: off", touchMinPx, density) {
            val nextCase = !currentState.caseSensitive
            currentState = currentState.copy(open = true, caseSensitive = nextCase)
            updateCaseToggleStyle(lastPalette)
            onQueryChanged(queryInput.text?.toString().orEmpty(), nextCase)
        }

        prevButton = makeBarButton("Prev", "Previous match", touchMinPx, density) {
            onStepMatch(false)
        }

        nextButton = makeBarButton("Next", "Next match", touchMinPx, density) {
            onStepMatch(true)
        }

        closeButton = makeBarButton("X", "Close find in page", touchMinPx, density) {
            onCloseRequested()
        }

        val controlsRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
        }
        controlsRow.addView(counterView)
        listOf(caseToggleButton, prevButton, nextButton, closeButton).forEach { btn ->
            controlsRow.addView(
                btn,
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply {
                    marginStart = dp(4, density)
                }
            )
        }
        val controlsScroll = HorizontalScrollView(context).apply {
            isHorizontalScrollBarEnabled = false
            overScrollMode = View.OVER_SCROLL_NEVER
            addView(
                controlsRow,
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.WRAP_CONTENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                )
            )
        }

        containerView.addView(
            queryInput,
            LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                marginEnd = dp(6, density)
            }
        )
        containerView.addView(
            controlsScroll,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )

        applyPalette(lastPalette)
    }

    fun open() {
        currentState = currentState.copy(open = true)
        containerView.visibility = View.VISIBLE
        queryInput.requestFocus()
        queryInput.selectAll()
        val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
        imm?.showSoftInput(queryInput, InputMethodManager.SHOW_IMPLICIT)
    }

    fun close() {
        currentState = FindInPageUiState(open = false)
        suppressWatcher = true
        queryInput.setText("")
        suppressWatcher = false
        counterView.text = "0/0"
        counterView.contentDescription = "Find in page closed"
        containerView.visibility = View.GONE
        val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
        imm?.hideSoftInputFromWindow(queryInput.windowToken, 0)
    }

    fun applyStateFromJson(json: String?) {
        val parsed = parseFindInPageJson(json) ?: return
        currentState = parsed
        if (!parsed.open) {
            containerView.visibility = View.GONE
            return
        }
        containerView.visibility = View.VISIBLE
        if (queryInput.text?.toString() != parsed.query) {
            suppressWatcher = true
            queryInput.setText(parsed.query)
            queryInput.setSelection(parsed.query.length)
            suppressWatcher = false
        }
        counterView.text = parsed.counterLabel
        counterView.contentDescription = if (parsed.announcement.isNotBlank()) {
            parsed.announcement
        } else {
            "Find in page matches: ${parsed.counterLabel}"
        }
        val hasMatches = parsed.totalMatches > 0
        prevButton.isEnabled = hasMatches
        nextButton.isEnabled = hasMatches
        prevButton.alpha = if (hasMatches) 1.0f else 0.45f
        nextButton.alpha = if (hasMatches) 1.0f else 0.45f
        updateCaseToggleStyle(lastPalette)
    }

    fun applyPalette(palette: AndroidChromePalette) {
        lastPalette = palette
        val density = context.resources.displayMetrics.density.coerceAtLeast(1f)
        containerView.setBackgroundColor(palette.humanTopBg)
        queryInput.setTextColor(palette.inkPrimary)
        queryInput.setHintTextColor(palette.inkMuted)
        queryInput.background = makePill(palette.humanOmniboxBg, palette.humanBorder, dp(16, density), density)

        val noMatches = currentState.query.isNotEmpty() && currentState.totalMatches == 0
        counterView.setTextColor(if (noMatches) palette.statusErrorText else palette.inkPrimary)

        listOf(prevButton, nextButton, closeButton).forEach { btn ->
            btn.setTextColor(palette.inkPrimary)
            btn.background = makePill(palette.navPillBg, palette.navPillBorder, dp(12, density), density)
        }
        updateCaseToggleStyle(palette)
    }

    private fun updateCaseToggleStyle(palette: AndroidChromePalette) {
        val density = context.resources.displayMetrics.density.coerceAtLeast(1f)
        if (currentState.caseSensitive) {
            caseToggleButton.contentDescription = "Match case: on"
            caseToggleButton.setTextColor(palette.humanOnAccent)
            caseToggleButton.background = makePill(palette.humanAccent, Color.TRANSPARENT, dp(12, density), density)
        } else {
            caseToggleButton.contentDescription = "Match case: off"
            caseToggleButton.setTextColor(palette.inkPrimary)
            caseToggleButton.background = makePill(palette.navPillBg, palette.navPillBorder, dp(12, density), density)
        }
    }

    private fun makeBarButton(
        label: String,
        a11yLabel: String,
        minTouchPx: Int,
        density: Float,
        onClick: () -> Unit
    ): Button = Button(context).apply {
        text = label
        contentDescription = a11yLabel
        textSize = 12f
        typeface = Typeface.create("sans-serif-medium", Typeface.BOLD)
        isAllCaps = false
        minWidth = minTouchPx
        minHeight = minTouchPx
        setPadding(dp(8, density), dp(4, density), dp(8, density), dp(4, density))
        stateListAnimator = null
        setOnClickListener { onClick() }
    }

    private fun dp(value: Int, density: Float): Int = (value * density).roundToInt()

    private fun makePill(
        fillColor: Int,
        strokeColor: Int,
        radiusPx: Int,
        density: Float
    ): GradientDrawable = GradientDrawable().apply {
        shape = GradientDrawable.RECTANGLE
        cornerRadius = radiusPx.toFloat()
        setColor(fillColor)
        if (strokeColor != Color.TRANSPARENT) {
            setStroke((1f * density).roundToInt().coerceAtLeast(1), strokeColor)
        }
    }
}
