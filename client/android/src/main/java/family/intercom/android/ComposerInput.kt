package family.intercom.android

import android.content.Context
import android.text.InputType
import android.view.KeyEvent
import android.view.inputmethod.BaseInputConnection
import android.view.inputmethod.EditorInfo
import android.widget.EditText

/** One send per unmodified Enter; Shift+Enter remains native multiline editing. */
class ComposerInput(context: Context, send: () -> Unit) : EditText(context) {
    init {
        setSingleLine(false)
        minLines = 1
        maxLines = 4
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES
        imeOptions = EditorInfo.IME_ACTION_SEND or EditorInfo.IME_FLAG_NO_EXTRACT_UI
        setHorizontallyScrolling(false)
        setOnKeyListener { _, keyCode, event ->
            if (keyCode != KeyEvent.KEYCODE_ENTER || event.isShiftPressed ||
                BaseInputConnection.getComposingSpanStart(text) >= 0) false
            else {
                if (event.action == KeyEvent.ACTION_DOWN && event.repeatCount == 0) send()
                true
            }
        }
        setOnEditorActionListener { _, action, event ->
            if (action == EditorInfo.IME_ACTION_SEND && event == null &&
                BaseInputConnection.getComposingSpanStart(text) < 0) { send(); true } else false
        }
    }
}
