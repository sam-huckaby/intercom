package family.intercom.android

import android.content.Intent
import android.view.KeyEvent
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class ComposerInputTest {
    @Test fun physicalEnterShiftEnterAndImeSend() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val activity = instrumentation.startActivitySync(Intent(instrumentation.targetContext, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
        try {
            instrumentation.runOnMainSync {
                var sends = 0
                val input = ComposerInput(activity) { sends++ }
                activity.setContentView(input)
                input.requestFocus()
                input.setText("First")
                input.setSelection(input.length())
                input.dispatchKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_ENTER))
                input.dispatchKeyEvent(KeyEvent(KeyEvent.ACTION_UP, KeyEvent.KEYCODE_ENTER))
                assertEquals(1, sends)
                assertEquals("First", input.text.toString())

                val now = android.os.SystemClock.uptimeMillis()
                input.dispatchKeyEvent(KeyEvent(now, now, KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_ENTER, 0, KeyEvent.META_SHIFT_ON))
                input.dispatchKeyEvent(KeyEvent(now, now, KeyEvent.ACTION_UP, KeyEvent.KEYCODE_ENTER, 0, KeyEvent.META_SHIFT_ON))
                assertEquals(1, sends)
                assertEquals("First\n", input.text.toString())

                input.onEditorAction(EditorInfo.IME_ACTION_SEND)
                assertEquals(2, sends)

                val connection = input.onCreateInputConnection(EditorInfo())!!
                assertTrue(connection.setComposingRegion(0, 3))
                assertTrue(BaseInputConnection.getComposingSpanStart(input.text) >= 0)
                input.dispatchKeyEvent(KeyEvent(KeyEvent.ACTION_DOWN, KeyEvent.KEYCODE_ENTER))
                assertEquals("Enter during IME composition must not send", 2, sends)
                connection.finishComposingText()
            }
        } finally { instrumentation.runOnMainSync { activity.finish() } }
    }
}
