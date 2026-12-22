package dev.rustbrowser

import android.view.KeyEvent
import android.view.inputmethod.EditorInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.util.concurrent.Executors

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AccessibleViewportViewImeTest {

    @Test
    fun textEditorOnlyActiveWhenEditableNodeFocusedAndInputConnectionForwardsCommitsAndBackspaces() {
        val context = RuntimeEnvironment.getApplication()
        val bridge = FakeBrowserBridge()
        val executor = Executors.newSingleThreadExecutor()
        val received = mutableListOf<Pair<String, Int>>()
        try {
            val view = AccessibleViewportView(
                context = context,
                bridge = bridge,
                ffiExecutor = executor,
                onActionDispatched = {},
                onViewportTextInput = { text, backspaceCount ->
                    received.add(text to backspaceCount)
                }
            )

            // Before an editable viewport node is focused, view is not a text editor.
            assertFalse(view.onCheckIsTextEditor())
            assertNull(view.onCreateInputConnection(EditorInfo()))

            // Focusing an editable node enables IME text editing.
            view.requestImeFocusForEditableNode(42L)
            assertTrue(view.onCheckIsTextEditor())

            val editorInfo = EditorInfo()
            val ic = view.onCreateInputConnection(editorInfo)
            assertNotNull("InputConnection should be created when editable node is focused", ic)

            // Commit text from soft keyboard.
            assertTrue(ic!!.commitText("hello", 1))
            assertEquals(listOf("hello" to 0), received)

            // Delete 2 characters before cursor via deleteSurroundingText.
            assertTrue(ic.deleteSurroundingText(2, 0))
            assertEquals(listOf("hello" to 0, "" to 2), received)

            // Hardware/soft KEYCODE_DEL key down triggers a single backspace.
            assertTrue(ic.sendKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_DEL)))
            assertEquals(listOf("hello" to 0, "" to 2, "" to 1), received)

            // KEYCODE_ENTER key down commits a newline.
            assertTrue(ic.sendKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_ENTER)))
            assertEquals(
                listOf("hello" to 0, "" to 2, "" to 1, "\n" to 0),
                received
            )

            // Clearing editable focus disables text editor mode again.
            view.clearImeEditableTarget()
            assertFalse(view.onCheckIsTextEditor())
            assertNull(view.onCreateInputConnection(EditorInfo()))
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun fakeBridgeRecordsViewportTextInputAndUpdatesEditableRegionValue() {
        val bridge = FakeBrowserBridge()
        bridge.editableInputs.add(
            FakeBrowserBridge.EditableInputRegion(
                nodeId = 17L,
                leftDp = 10f,
                topDp = 20f,
                rightDp = 200f,
                bottomDp = 64f,
                value = "ab"
            )
        )

        // Tapping the editable region returns focused_node_editable=true and node id 17.
        val tapJson = bridge.dispatchTouchTap(50f, 40f, 0)
        assertNotNull(tapJson)
        assertTrue(tapJson!!.contains("\"focused_node_editable\":true"))
        assertTrue(tapJson.contains("\"focused_viewport_node_id\":17"))

        // Dispatching text input mutates value and records the call.
        val commitJson = bridge.dispatchViewportTextInput("cd", 0)
        assertNotNull(commitJson)
        assertTrue(commitJson!!.contains("\"consumed\":true"))
        assertTrue(commitJson.contains("\"value\":\"abcd\""))

        val delJson = bridge.dispatchViewportTextInput("", 1)
        assertNotNull(delJson)
        assertTrue(delJson!!.contains("\"consumed\":true"))
        assertTrue(delJson.contains("\"value\":\"abc\""))
        assertEquals(
            listOf(
                FakeBrowserBridge.ViewportTextInputCall("cd", 0),
                FakeBrowserBridge.ViewportTextInputCall("", 1)
            ),
            bridge.recordedViewportTextInputs.toList()
        )
    }
}
