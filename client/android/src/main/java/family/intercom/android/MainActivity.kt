package family.intercom.android

import android.app.Activity
import android.app.AlertDialog
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.text.InputType
import android.view.*
import android.view.inputmethod.InputMethodManager
import android.view.inputmethod.EditorInfo
import android.widget.*
import kotlinx.coroutines.*
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Native views avoid a WebView/Play-services dependency on the older displays. */
class MainActivity : Activity() {
    private val repository get() = (application as IntercomApplication).repository
    private var foreground: CoroutineScope? = null
    private var network: Job? = null
    private lateinit var root: LinearLayout
    private var screen = ""
    private var selected: ConversationId? = null
    private var query = ""
    private var composer: EditText? = null
    private var sendButton: Button? = null
    private var notice: TextView? = null
    private var connectionButton: Button? = null
    private var conversationList: ListView? = null
    private var messageList: ListView? = null
    private var title: TextView? = null
    private var busy = false
    private var sending = false
    private var failure = ""
    private var restoredDraft: String? = null
    private val paper = Color.rgb(246, 243, 236)
    private val ink = Color.rgb(35, 53, 47)
    private val muted = Color.rgb(92, 104, 98)
    private val green = Color.rgb(56, 99, 88)
    private val line = Color.rgb(218, 222, 211)
    private val timeFormat = SimpleDateFormat("MMM d · h:mm a", Locale.getDefault())

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        savedInstanceState?.let {
            it.getString("device")?.let { id -> selected = ConversationId(id, it.getString("peer")) }
            query = it.getString("query").orEmpty()
            restoredDraft = it.getString("draft")
        }
        root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            fitsSystemWindows = true
            setBackgroundColor(paper)
            val side = if (resources.configuration.screenWidthDp >= 700) 44 else 20
            setPadding(dp(side), dp(12), dp(side), dp(8))
        }
        setContentView(root)
        root.addView(label("Opening Intercom…", 20))
    }

    override fun onStart() {
        super.onStart()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate + CoroutineExceptionHandler { _, error ->
            failure = "Local state could not be refreshed. Saved messages have not been removed."
            updateNotice()
            toast(error.message ?: failure)
        })
        foreground = scope
        scope.launch {
            try {
                withContext(Dispatchers.IO) { repository.initialize() }
                launch { repository.state.collect { render(it) } }
                launch {
                    while (isActive) {
                        delay(30_000)
                        // Local labels only: never a background/network poll.
                        withContext(Dispatchers.IO) { repository.refresh() }
                    }
                }
                if (repository.state.value.enrollment == Enrollment.READY) startConnection()
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                root.removeAllViews()
                root.addView(label("Unable to open private storage", 26, serif = true))
                root.addView(label("Your identity has not been replaced. ${e.message.orEmpty()}", 16))
            }
        }
    }

    override fun onPause() {
        persistDraft()
        super.onPause()
    }

    override fun onStop() {
        foreground?.cancel()
        foreground = null
        network = null
        busy = false
        repository.suspendConnection()
        super.onStop()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        selected?.let { outState.putString("device", it.deviceId); outState.putString("peer", it.peerId) }
        outState.putString("query", query)
        outState.putString("draft", composer?.text?.toString())
        super.onSaveInstanceState(outState)
    }

    @Deprecated("Legacy API for Android 9 devices")
    override fun onBackPressed() {
        if (selected != null) {
            persistDraft()
            selected = null
            hideKeyboard()
            screen = ""
            render(repository.state.value)
        } else super.onBackPressed()
    }

    private fun persistDraft() {
        if (sending) return // The send transaction owns draft clearing until it finishes.
        val id = selected ?: return
        composer?.let { repository.saveDraft(id, it.text.toString(), immediate = true) }
    }

    private fun startConnection() {
        if (network?.isActive == true) return
        failure = ""
        updateNotice()
        network = foreground?.launch {
            try {
                withContext(Dispatchers.IO) {
                    repository.runForegroundSession()
                }
            } catch (e: Exception) {
                if (e is CancellationException) throw e
                repository.suspendConnection()
                failure = friendly(e)
                updateNotice()
            }
        }
    }

    private fun render(state: ChatState) {
        val next = if (state.enrollment == Enrollment.READY) selected?.key ?: "list" else state.enrollment.name
        if (next != screen) {
            screen = next
            root.removeAllViews()
            composer = null; sendButton = null; notice = null; connectionButton = null
            conversationList = null; messageList = null; title = null
            when (state.enrollment) {
                Enrollment.NEW, Enrollment.REQUESTING -> setup(state)
                Enrollment.CODE -> pairing(state)
                Enrollment.REVOKED -> root.addView(label("This device is no longer enrolled.", 24, serif = true))
                Enrollment.READY -> if (selected == null) conversations() else conversation()
            }
        }
        if (state.enrollment == Enrollment.READY) {
            if (selected == null) refreshConversations() else refreshMessages()
            updateNotice()
        }
    }

    private fun setup(state: ChatState) {
        val scroll = ScrollView(this)
        val body = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(0, dp(16), 0, dp(16)) }
        scroll.addView(body)
        root.addView(scroll)
        body.addView(label("A little closer.", 38, serif = true))
        body.addView(label("Connect this device to your household gateway.", 17).apply { setPadding(0, dp(8), 0, dp(24)) })
        body.addView(label("Gateway address", 14))
        val address = field("192.168.1.20:3210").apply {
            contentDescription = "Gateway address"
            setText(state.address)
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            isEnabled = state.enrollment == Enrollment.NEW
        }
        body.addView(address)
        body.addView(label("Device name", 14).apply { setPadding(0, dp(12), 0, 0) })
        val name = field("Kitchen").apply {
            contentDescription = "Device name"
            setText(state.name); isEnabled = state.enrollment == Enrollment.NEW
        }
        body.addView(name)
        val http = CheckBox(this).apply {
            text = "Use HTTP on my trusted private network"
            setTextColor(ink); textSize = 15f; minHeight = dp(48); buttonTintList = android.content.res.ColorStateList.valueOf(green)
            isEnabled = state.enrollment == Enrollment.NEW
        }
        body.addView(http)
        foreground?.launch { http.isChecked = withContext(Dispatchers.IO) { repository.allowsHttp() } }
        body.addView(label("HTTP does not encrypt LAN traffic. HTTPS certificates are always verified.", 13))
        val error = label("", 15).apply { setTextColor(Color.rgb(145, 55, 40)); accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
        body.addView(error)
        val request = button(if (state.enrollment == Enrollment.NEW) "Request access" else "Retry request") {}
        request.setOnClickListener {
            if (busy) return@setOnClickListener
            hideKeyboard()
            busy = true; request.isEnabled = false; error.text = ""
            foreground?.launch {
                try {
                    withContext(Dispatchers.IO) { repository.requestAccess(address.text.toString(), name.text.toString(), http.isChecked) }
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    error.text = friendly(e)
                    failure = friendly(e)
                } finally { busy = false; request.isEnabled = true }
            }
        }
        body.addView(request)
        if (state.enrollment == Enrollment.REQUESTING) {
            body.addView(label("The same pending identity will be reused. If the request expired or the gateway restarted, start a new request.", 14))
            body.addView(button("Start a new request") { confirmNewPairing() })
            if (failure.isNotEmpty()) error.text = failure
        }
    }

    private fun pairing(state: ChatState) {
        root.addView(label("Let yourself in.", 36, serif = true))
        root.addView(label("On your gateway’s Devices screen, enter this code to approve ${state.name}.", 17).apply { setPadding(0, dp(12), 0, dp(12)) })
        root.addView(label(state.code.chunked(3).joinToString("  "), 48).apply {
            typeface = Typeface.create("monospace", Typeface.NORMAL)
            contentDescription = "Pairing code ${state.code.toCharArray().joinToString(" ")}"
            setPadding(0, dp(4), 0, dp(8))
        })
        val error = label("", 15).apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
        root.addView(error)
        val continueButton = button("Continue after approval") {}
        continueButton.setOnClickListener {
            if (busy) return@setOnClickListener
            busy = true; continueButton.isEnabled = false
            foreground?.launch {
                try {
                    if (withContext(Dispatchers.IO) { repository.continueAfterApproval() }) startConnection()
                    else error.text = "Still waiting. Enter this code in the gateway’s Devices screen first."
                } catch (e: Exception) {
                    if (e is CancellationException) throw e
                    error.text = friendly(e)
                } finally { busy = false; continueButton.isEnabled = true }
            }
        }
        root.addView(continueButton)
        root.addView(button("Start a new request") { confirmNewPairing() })
    }

    private fun confirmNewPairing() {
        AlertDialog.Builder(this).setTitle("Start pairing again?")
            .setMessage("Discard this unapproved request and generate a new device identity? Your administrator can reject the old request.")
            .setNegativeButton("Keep request", null)
            .setPositiveButton("Start again") { _, _ ->
                foreground?.launch {
                    try { withContext(Dispatchers.IO) { repository.restartPendingPairing() } }
                    catch (e: Exception) { if (e !is CancellationException) toast(friendly(e)) }
                }
            }.show()
    }

    private fun conversations() {
        val heading = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        heading.addView(label("Conversations", 34, serif = true), LinearLayout.LayoutParams(0, dp(58), 1f))
        connectionButton = button("Reconnect") {
            if (!repository.state.value.online) startConnection()
            else foreground?.launch {
                try { withContext(Dispatchers.IO) { repository.refreshDirectory() } }
                catch (e: Exception) { if (e is CancellationException) throw e; toast(friendly(e)) }
            }
        }
        heading.addView(connectionButton)
        root.addView(heading)
        val search = field("Search conversations").apply { setText(query); contentDescription = "Search conversations" }
        search.addTextChangedListener(watcher { query = it; refreshConversations() })
        root.addView(search, LinearLayout.LayoutParams(-1, dp(52)).apply { bottomMargin = dp(10) })
        notice = label("", 13).apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
        root.addView(notice)
        val list = ListView(this).apply {
            divider = null; cacheColorHint = paper; setBackgroundColor(paper)
            adapter = ConversationAdapter()
            setOnItemClickListener { _, _, position, _ ->
                val row = (adapter as ConversationAdapter).rows[position]
                selected = row.id; screen = ""; hideKeyboard(); render(repository.state.value)
            }
        }
        conversationList = list
        root.addView(list, LinearLayout.LayoutParams(-1, 0, 1f))
        root.addView(label("Private by design. History stays on this device.", 12).apply { setPadding(0, dp(6), 0, dp(4)) })
    }

    private fun conversation() {
        val heading = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        heading.addView(button("‹ Back") { onBackPressed() })
        title = label("", 28, serif = true).apply { setPadding(dp(12), 0, 0, 0); maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.END }
        heading.addView(title, LinearLayout.LayoutParams(0, dp(54), 1f))
        root.addView(heading)
        val statusRow = LinearLayout(this).apply { gravity = Gravity.CENTER_VERTICAL }
        notice = label("", 13).apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE }
        statusRow.addView(notice, LinearLayout.LayoutParams(0, -2, 1f))
        connectionButton = button("Reconnect") { startConnection() }
        statusRow.addView(connectionButton)
        root.addView(statusRow)
        val list = ListView(this).apply {
            divider = null; cacheColorHint = paper; setBackgroundColor(paper)
            transcriptMode = ListView.TRANSCRIPT_MODE_NORMAL
            setStackFromBottom(true)
            divider = android.graphics.drawable.ColorDrawable(paper)
            dividerHeight = dp(12)
            adapter = MessageAdapter()
        }
        messageList = list
        root.addView(list, LinearLayout.LayoutParams(-1, 0, 1f))
        val composeRow = LinearLayout(this).apply {
            gravity = Gravity.BOTTOM
            setPadding(0, dp(8), 0, dp(4))
        }
        val input = ComposerInput(this) { send() }.apply {
            styleField(this, "Write a message…")
            contentDescription = "Message"
        }
        composer = input
        composeRow.addView(input, LinearLayout.LayoutParams(0, -2, 1f))
        sendButton = button("Send") { send() }
        composeRow.addView(sendButton, LinearLayout.LayoutParams(-2, dp(52)).apply { marginStart = dp(12) })
        root.addView(composeRow)
        val id = selected!!
        foreground?.launch {
            val draft = restoredDraft ?: withContext(Dispatchers.IO) { repository.draft(id) }
            restoredDraft = null
            if (composer === input && input.text.isEmpty()) { input.setText(draft); input.setSelection(input.length()) }
            input.addTextChangedListener(watcher { repository.saveDraft(id, it); updateSendButton() })
            updateSendButton()
        }
    }

    private fun send() {
        val input = composer ?: return
        val id = selected ?: return
        val text = input.text.toString()
        if (sending || text.isBlank()) return
        if (!repository.state.value.online) { toast("Reconnect before sending. Your draft is still here."); return }
        sending = true
        input.isEnabled = false
        updateSendButton()
        foreground?.launch {
            try {
                withContext(Dispatchers.IO) { repository.send(id, text) { input.setText("") } }
                messageList?.setSelection((messageList?.adapter?.count ?: 1) - 1)
            } catch (e: Exception) {
                // A journaled message is the authoritative retry target, never a new ID.
                val persistedDraft = withContext(NonCancellable + Dispatchers.IO) { repository.draft(id) }
                if (persistedDraft.isEmpty()) input.setText("")
                if (e is CancellationException) throw e
                toast(friendly(e))
            } finally {
                sending = false; input.isEnabled = true; updateSendButton()
            }
        }
    }

    private fun refreshConversations() {
        val adapter = conversationList?.adapter as? ConversationAdapter ?: return
        adapter.rows = ConversationProjection.filter(repository.state.value.conversations, query)
        adapter.notifyDataSetChanged()
        if (adapter.rows.isEmpty()) notice?.text = if (query.isBlank()) "No other devices yet. Approve another device to begin." else "No conversations match “$query”."
    }

    private fun refreshMessages() {
        val conversation = repository.state.value.conversations.find { it.id == selected }
        title?.text = conversation?.name ?: "Conversation"
        val adapter = messageList?.adapter as? MessageAdapter ?: return
        adapter.rows = conversation?.messages.orEmpty()
        adapter.notifyDataSetChanged()
        updateSendButton()
    }

    private fun updateSendButton() {
        val canSend = repository.state.value.conversations.find { it.id == selected }?.canSend == true
        sendButton?.isEnabled = !sending && canSend && repository.state.value.online && !composer?.text.isNullOrBlank()
    }

    private fun updateNotice() {
        val state = repository.state.value
        connectionButton?.visibility = if (state.online && selected != null) View.GONE else View.VISIBLE
        connectionButton?.text = if (state.online) "Refresh" else "Reconnect"
        notice?.text = when {
            failure.isNotEmpty() -> "$failure · Tap Reconnect."
            !state.online -> "Offline · Retained messages are available."
            selected != null && state.conversations.find { it.id == selected }?.canSend != true -> "This device is unavailable for sending."
            selected != null && state.conversations.find { it.id == selected }?.messages.isNullOrEmpty() -> "A quiet space. Say hello."
            selected == null && state.conversations.isEmpty() -> "No other devices yet. Approve another device to begin."
            selected == null && ConversationProjection.filter(state.conversations, query).isEmpty() -> "No conversations match “$query”."
            else -> ""
        }
        updateSendButton()
    }

    private inner class ConversationAdapter : BaseAdapter() {
        var rows = emptyList<Conversation>()
        override fun getCount() = rows.size
        override fun getItem(position: Int) = rows[position]
        override fun getItemId(position: Int) = position.toLong()
        override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
            val view = (convertView as? LinearLayout) ?: LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(4), dp(16), dp(4), dp(16))
                minimumHeight = dp(92)
                addView(label("", 22, serif = true))
                addView(label("", 14))
            }
            val row = rows[position]
            (view.getChildAt(0) as TextView).text = row.name
            (view.getChildAt(1) as TextView).apply {
                maxLines = 1; ellipsize = android.text.TextUtils.TruncateAt.END
                val last = row.latest
                text = if (last == null) "Start a conversation" else "${if (last.outgoing) "You: " else ""}${last.text.ifBlank { "Media message" }}  ·  ${timestamp(last.time)}"
            }
            return view
        }
    }

    private inner class MessageAdapter : BaseAdapter() {
        var rows = emptyList<ChatMessage>()
        override fun getCount() = rows.size
        override fun getItem(position: Int) = rows[position]
        override fun getItemId(position: Int) = position.toLong()
        override fun getView(position: Int, convertView: View?, parent: ViewGroup): View {
            val view = (convertView as? LinearLayout) ?: LinearLayout(this@MainActivity).apply {
                orientation = LinearLayout.VERTICAL
                setPadding(dp(16), dp(12), dp(16), dp(12))
                addView(label("", 12))
                addView(label("", 18).apply { setTextIsSelectable(true); setPadding(0, dp(5), 0, dp(5)) })
                addView(label("", 12))
                addView(button("Retry") {})
            }
            val row = rows[position]
            view.background = rounded(if (row.outgoing) Color.rgb(232, 237, 226) else paper, 12)
            (view.getChildAt(0) as TextView).text = "${if (row.outgoing) "You" else title?.text}  ·  ${timestamp(row.time)}"
            (view.getChildAt(1) as TextView).text = row.text + if (row.media) "\n[Media message — viewing is not available in this text-only version]" else ""
            (view.getChildAt(2) as TextView).apply { text = row.status; visibility = if (row.outgoing) View.VISIBLE else View.GONE }
            (view.getChildAt(3) as Button).apply {
                visibility = if (row.outgoing && row.canRetry) View.VISIBLE else View.GONE
                text = if (row.status == "Not sent") "Send saved message" else "Retry"
                isEnabled = repository.state.value.online && !sending
                setOnClickListener {
                    isEnabled = false
                    this@MainActivity.foreground?.launch {
                        try { withContext(Dispatchers.IO) { repository.retry(row.id) } }
                        catch (e: Exception) { if (e is CancellationException) throw e; toast(friendly(e)) }
                        finally { isEnabled = true }
                    }
                }
            }
            return view
        }
    }

    private fun timestamp(time: Long) = if (time == 0L) "Time unavailable" else timeFormat.format(Date(time))
    private fun dp(value: Int) = (resources.displayMetrics.density * value).toInt()
    private fun label(value: String, size: Int, serif: Boolean = false) = TextView(this).apply {
        text = value; textSize = size.toFloat(); setTextColor(if (size <= 17) muted else ink)
        typeface = Typeface.create(if (serif) "serif" else "sans-serif", Typeface.NORMAL)
        gravity = Gravity.CENTER_VERTICAL
    }
    private fun field(placeholder: String) = EditText(this).apply {
        styleField(this, placeholder)
        setSingleLine(true)
    }
    private fun styleField(field: EditText, placeholder: String) = field.apply {
        imeOptions = imeOptions or EditorInfo.IME_FLAG_NO_EXTRACT_UI
        hint = placeholder; textSize = 17f; setTextColor(ink); setHintTextColor(muted)
        background = rounded(Color.rgb(255, 253, 248), 10, line)
        setPadding(dp(16), dp(12), dp(16), dp(12)); minHeight = dp(52)
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
    }
    private fun button(value: String, action: () -> Unit) = Button(this).apply {
        text = value; isAllCaps = false; textSize = 15f; setTextColor(green)
        minHeight = dp(48); minimumWidth = dp(72)
        backgroundTintList = android.content.res.ColorStateList.valueOf(Color.rgb(228, 233, 221))
        setOnClickListener { action() }
    }
    private fun rounded(color: Int, radius: Int, stroke: Int? = null) = GradientDrawable().apply {
        setColor(color); cornerRadius = dp(radius).toFloat(); stroke?.let { setStroke(dp(1), it) }
    }
    private fun watcher(action: (String) -> Unit) = object : TextWatcher {
        override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
        override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) { action(s.toString()) }
        override fun afterTextChanged(s: Editable?) {}
    }
    private fun hideKeyboard() { (getSystemService(INPUT_METHOD_SERVICE) as InputMethodManager).hideSoftInputFromWindow(root.windowToken, 0) }
    private fun toast(message: String) { Toast.makeText(this, message, Toast.LENGTH_LONG).show() }
    private fun friendly(error: Exception): String = when {
        error.message?.contains("TRANSPORT_UNCONFIRMED") == true -> "Connection could not be confirmed. Check the gateway address and network."
        error.message?.contains("REVOKED") == true -> "This device’s access was revoked."
        error.message?.contains("16,000") == true -> error.message!!
        error is IllegalArgumentException -> error.message ?: "Check the address and device name."
        else -> error.message?.take(180) ?: "Something went wrong. Your saved identity and messages have been kept."
    }
}
