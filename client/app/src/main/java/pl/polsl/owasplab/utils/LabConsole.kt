package pl.polsl.owasplab.utils

import android.app.Activity
import android.app.Dialog
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.res.ColorStateList
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.style.ForegroundColorSpan
import android.text.style.StyleSpan
import android.view.ViewGroup
import android.view.Window
import android.widget.Toast
import androidx.core.graphics.toColorInt
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import org.json.JSONArray
import org.json.JSONObject
import pl.polsl.owasplab.R
import pl.polsl.owasplab.databinding.LayoutConsoleCardBinding

class LabConsole(
    private val activity: Activity,
    private val binding: LayoutConsoleCardBinding,
    defaultWrapLines: Boolean = true,
) {
    enum class State(
        val defaultBadge: String,
        val accentHex: String,
        val badgeBgHex: String,
    ) {
        IDLE("GOTOWY", "#8B949E", "#21262D"),
        LOADING("PRACA...", "#79C0FF", "#1F3A5F"),
        SUCCESS("SUKCES", "#56D364", "#163826"),
        WARNING("UWAGA", "#E3B341", "#3D2B10"),
        ERROR("BŁĄD", "#FF7B72", "#491B1E"),
        INFO("INFO", "#79C0FF", "#1F3A5F"),
        DUMP("INSPEKCJA", "#D2A8FF", "#2E204B"),
    }

    enum class StatusTone(val colorHex: String) {
        SUCCESS("#56D364"),
        WARNING("#E3B341"),
        DANGER("#FF7B72"),
        INFO("#79C0FF"),
        MUTED("#8B949E"),
    }

    enum class CodeFormat { AUTO, XML, JSON, HEX, PLAIN }

    private var currentState: State = State.IDLE
    private var currentBadgeText: String = State.IDLE.defaultBadge
    private var currentContent: CharSequence = DEFAULT_IDLE_TEXT
    private var wrapLines: Boolean = defaultWrapLines
    private var expandedDialog: Dialog? = null
    private var expandedBinding: LayoutConsoleCardBinding? = null

    init {
        setupControls(binding, isFullscreen = false)
        applyWrapMode(binding)
        applyContentTo(binding, scrollToTop = false)
    }

    fun reset() {
        currentState = State.IDLE
        currentBadgeText = State.IDLE.defaultBadge
        currentContent = SpannableStringBuilder().apply {
            appendStyled(DEFAULT_IDLE_TEXT, COLOR_MUTED)
        }
        syncAllViews()
    }

    fun loading(message: String, badgeText: String? = null) {
        render(State.LOADING, badgeText = badgeText) {
            text(message, COLOR_INFO)
        }
    }

    fun info(
        title: String,
        body: String? = null,
        note: String? = null,
        badgeText: String? = null,
    ) {
        render(State.INFO, badgeText = badgeText) {
            heading(title, COLOR_INFO)
            if (!body.isNullOrBlank()) {
                spacer()
                code(body)
            }
            if (!note.isNullOrBlank()) {
                spacer()
                note(note)
            }
        }
    }

    fun success(
        title: String,
        body: String? = null,
        note: String? = null,
        badgeText: String? = null,
    ) {
        render(State.SUCCESS, badgeText = badgeText) {
            heading(title, COLOR_SUCCESS)
            if (!body.isNullOrBlank()) {
                spacer()
                code(body)
            }
            if (!note.isNullOrBlank()) {
                spacer()
                note(note)
            }
        }
    }

    fun warning(
        title: String,
        body: String? = null,
        note: String? = null,
        badgeText: String? = null,
    ) {
        render(State.WARNING, badgeText = badgeText) {
            heading(title, COLOR_WARNING)
            if (!body.isNullOrBlank()) {
                spacer()
                code(body)
            }
            if (!note.isNullOrBlank()) {
                spacer()
                note(note)
            }
        }
    }

    fun error(
        title: String,
        details: String? = null,
        badgeText: String? = null,
    ) {
        render(State.ERROR, badgeText = badgeText) {
            heading(title, COLOR_ERROR)
            if (!details.isNullOrBlank()) {
                spacer()
                text(details.trim(), COLOR_TEXT)
            }
        }
    }

    fun render(
        state: State,
        badgeText: String? = null,
        wrapLines: Boolean? = null,
        block: ConsoleBuilder.() -> Unit,
    ) {
        if ((wrapLines != null) && (wrapLines != this.wrapLines)) {
            this.wrapLines = wrapLines
            applyWrapMode(binding)
            expandedBinding?.let { applyWrapMode(it) }
        }
        currentState = state
        currentBadgeText = badgeText ?: state.defaultBadge
        currentContent = ConsoleBuilder().apply(block).build()
        syncAllViews()
    }

    private fun setupControls(target: LayoutConsoleCardBinding, isFullscreen: Boolean) {
        target.svConsole.addOnLayoutChangeListener { _, left, _, right, _, oldLeft, _, oldRight, _ ->
            if ((right - left) != (oldRight - oldLeft)) {
                applyWrapMode(target)
            }
        }

        target.btnWrap.setOnClickListener {
            wrapLines = !wrapLines
            applyWrapMode(binding)
            expandedBinding?.let { applyWrapMode(it) }
            val stateLabel =
                if (wrapLines) "WŁĄCZONE (dopasowane do ekranu)" else "WYŁĄCZONE (przewijanie poziome)"
            Toast.makeText(activity, "Zawijanie wierszy: $stateLabel", Toast.LENGTH_SHORT).show()
        }

        target.btnCopy.setOnClickListener {
            val clipboard =
                activity.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
            clipboard?.let {
                @Suppress("UsePropertyAccessSyntax")
                it.setPrimaryClip(
                    ClipData.newPlainText(
                        "OWASP Lab Console",
                        currentContent.toString()
                    )
                )
                Toast.makeText(activity, "Skopiowano zawartość konsoli.", Toast.LENGTH_SHORT).show()
            }
        }

        target.btnClear.setOnClickListener {
            reset()
        }

        if (isFullscreen) {
            target.btnExpand.setImageResource(R.drawable.ic_console_close)
            target.btnExpand.contentDescription = "Zamknij powiększenie"
            target.btnExpand.setOnClickListener {
                expandedDialog?.dismiss()
            }
        } else {
            target.btnExpand.setImageResource(R.drawable.ic_console_expand)
            target.btnExpand.contentDescription = "Powiększ konsolę"
            target.btnExpand.setOnClickListener {
                openExpandedDialog()
            }
        }
    }

    private fun openExpandedDialog() {
        if (expandedDialog?.isShowing == true) return

        val dialogBinding = LayoutConsoleCardBinding.inflate(activity.layoutInflater)
        dialogBinding.root.setPadding(0, 0, 0, 0)
        dialogBinding.root.setBackgroundColor("#161B22".toColorInt())
        dialogBinding.cardConsole.radius = 0f
        dialogBinding.cardConsole.strokeWidth = 0

        val dialog = Dialog(activity, android.R.style.Theme_Black_NoTitleBar_Fullscreen).apply {
            requestWindowFeature(Window.FEATURE_NO_TITLE)
            setContentView(dialogBinding.root)
            window?.let { win ->
                win.setLayout(
                    ViewGroup.LayoutParams.MATCH_PARENT,
                    ViewGroup.LayoutParams.MATCH_PARENT
                )
                WindowCompat.getInsetsController(win, dialogBinding.root).apply {
                    isAppearanceLightStatusBars = false
                    isAppearanceLightNavigationBars = false
                }
            }
            setOnDismissListener {
                expandedBinding = null
                expandedDialog = null
            }
        }

        ViewCompat.setOnApplyWindowInsetsListener(dialogBinding.root) { view, insets ->
            val bars =
                insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
            insets
        }

        expandedBinding = dialogBinding
        expandedDialog = dialog
        setupControls(dialogBinding, isFullscreen = true)
        applyWrapMode(dialogBinding)
        applyContentTo(dialogBinding, scrollToTop = true)
        dialog.show()
    }

    private fun syncAllViews() {
        applyContentTo(binding, scrollToTop = true)
        expandedBinding?.let { applyContentTo(it, scrollToTop = true) }
    }

    private fun applyContentTo(target: LayoutConsoleCardBinding, scrollToTop: Boolean) {
        val accentColor = currentState.accentHex.toColorInt()
        val badgeBgColor = currentState.badgeBgHex.toColorInt()

        target.vStatusDot.background = GradientDrawable().apply {
            shape = GradientDrawable.OVAL
            setColor(accentColor)
        }

        target.tvConsoleBadge.text = currentBadgeText
        target.tvConsoleBadge.setTextColor(accentColor)
        target.tvConsoleBadge.background = GradientDrawable().apply {
            setColor(badgeBgColor)
            cornerRadius = 10f
        }

        target.tvConsole.text = currentContent
        if (scrollToTop) {
            target.svConsole.post {
                target.svConsole.scrollTo(0, 0)
                target.hsvConsole.scrollTo(0, 0)
            }
        }
    }

    private fun applyWrapMode(target: LayoutConsoleCardBinding) {
        val tintColor = (if (wrapLines) COLOR_ACCENT else COLOR_MUTED).toColorInt()
        target.btnWrap.imageTintList = ColorStateList.valueOf(tintColor)

        val viewportWidth = target.svConsole.width
        if (wrapLines) {
            target.hsvConsole.isFillViewport = true
            if (viewportWidth > 0) {
                target.tvConsole.minWidth = viewportWidth
                target.tvConsole.maxWidth = viewportWidth
            }
            target.hsvConsole.post { target.hsvConsole.scrollTo(0, 0) }
        } else {
            target.hsvConsole.isFillViewport = true
            if (viewportWidth > 0) {
                target.tvConsole.minWidth = viewportWidth
            }
            target.tvConsole.maxWidth = Int.MAX_VALUE
        }
        target.tvConsole.requestLayout()
    }

    class ConsoleBuilder {
        private val sb = SpannableStringBuilder()

        fun title(text: String) {
            ensureLineBreak()
            sb.appendStyled(text.trim(), COLOR_TITLE, bold = true)
        }

        fun heading(text: String, colorHex: String = COLOR_TITLE) {
            ensureLineBreak()
            sb.appendStyled(text.trim(), colorHex, bold = true)
        }

        fun section(title: String) {
            if (sb.isNotEmpty()) {
                sb.append("\n\n")
            }
            sb.appendStyled("▌ ", COLOR_ACCENT, bold = true)
            sb.appendStyled(title.trim(), COLOR_ACCENT, bold = true)
        }

        fun field(label: String, value: String, valueColorHex: String = COLOR_TEXT) {
            ensureLineBreak()
            sb.appendStyled("$label: ", COLOR_MUTED)
            sb.appendStyled(value.trim(), valueColorHex)
        }

        fun bullet(label: String, value: String, valueColorHex: String = COLOR_TEXT) {
            ensureLineBreak()
            sb.appendStyled("• $label: ", COLOR_MUTED)
            sb.appendStyled(value, valueColorHex)
        }

        fun status(text: String, tone: StatusTone = StatusTone.INFO) {
            ensureLineBreak()
            sb.appendStyled(text.trim(), tone.colorHex, bold = true)
        }

        fun command(cmd: String) {
            ensureLineBreak()
            sb.appendStyled("$ ", COLOR_MUTED, bold = true)
            sb.appendStyled(cmd.trim(), COLOR_COMMAND)
        }

        fun note(text: String) {
            ensureLineBreak()
            sb.appendStyled(text.trim(), COLOR_MUTED)
        }

        fun text(text: String, colorHex: String = COLOR_TEXT, bold: Boolean = false) {
            ensureLineBreak()
            sb.appendStyled(text, colorHex, bold = bold)
        }

        fun spacer() {
            if (sb.isNotEmpty() && !sb.endsWith("\n\n")) {
                if (sb.endsWith("\n")) sb.append("\n") else sb.append("\n\n")
            }
        }

        fun code(rawContent: String, format: CodeFormat = CodeFormat.AUTO) {
            val cleaned = rawContent.trim()
            if (cleaned.isEmpty()) return
            ensureLineBreak()

            val detected = when (format) {
                CodeFormat.AUTO -> detectFormat(cleaned)
                else -> format
            }

            when (detected) {
                CodeFormat.JSON -> appendFormattedJson(cleaned)
                CodeFormat.XML -> appendHighlightedXml(cleaned)
                CodeFormat.HEX -> appendHighlightedHex(cleaned)
                CodeFormat.PLAIN, CodeFormat.AUTO -> sb.appendStyled(cleaned, COLOR_TEXT)
            }
        }

        fun build(): CharSequence = sb

        private fun ensureLineBreak() {
            if (sb.isNotEmpty() && !sb.endsWith("\n")) {
                sb.append("\n")
            }
        }

        private fun detectFormat(text: String): CodeFormat {
            val trimmed = text.trimStart()
            return when {
                trimmed.startsWith("{") || trimmed.startsWith("[") -> CodeFormat.JSON
                trimmed.startsWith("<") -> CodeFormat.XML
                trimmed.contains("Hex:", ignoreCase = false) -> CodeFormat.HEX
                else -> CodeFormat.PLAIN
            }
        }

        private fun appendFormattedJson(raw: String) {
            val pretty = runCatching {
                val trimmed = raw.trim()
                when {
                    trimmed.startsWith("{") -> JSONObject(trimmed).toString(2)
                    trimmed.startsWith("[") -> JSONArray(trimmed).toString(2)
                    else -> raw
                }
            }.getOrDefault(raw)

            val start = sb.length
            sb.append(pretty)
            sb.setSpan(
                ForegroundColorSpan(COLOR_TEXT.toColorInt()),
                start,
                sb.length,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
            )

            val keyRegex = Regex("\"([^\"\\\\]|\\\\.)*\"\\s*:")
            keyRegex.findAll(pretty).forEach { match ->
                val colonIndex = match.range.last
                sb.setSpan(
                    ForegroundColorSpan(COLOR_TITLE.toColorInt()),
                    start + match.range.first,
                    start + colonIndex,
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE,
                )
            }

            val strValueRegex = Regex(":\\s*(\"([^\"\\\\]|\\\\.)*\")")
            strValueRegex.findAll(pretty).forEach { match ->
                val group = match.groups[1] ?: return@forEach
                sb.setSpan(
                    ForegroundColorSpan(COLOR_STRING.toColorInt()),
                    start + group.range.first,
                    start + group.range.last + 1,
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                )
            }

            val primitiveRegex = Regex(":\\s*(-?\\d+(?:\\.\\d+)?|true|false|null)\\b")
            primitiveRegex.findAll(pretty).forEach { match ->
                val group = match.groups[1] ?: return@forEach
                sb.setSpan(
                    ForegroundColorSpan(COLOR_COMMAND.toColorInt()),
                    start + group.range.first,
                    start + group.range.last + 1,
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                )
            }
        }

        private fun appendHighlightedXml(raw: String) {
            val start = sb.length
            sb.append(raw)
            sb.setSpan(
                ForegroundColorSpan(COLOR_TEXT.toColorInt()),
                start,
                sb.length,
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
            )

            val tagRegex = Regex("</?[A-Za-z0-9_:-]+|\\??/?>")
            tagRegex.findAll(raw).forEach { match ->
                sb.setSpan(
                    ForegroundColorSpan(COLOR_COMMAND.toColorInt()),
                    start + match.range.first,
                    start + match.range.last + 1,
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                )
            }

            val attrRegex = Regex("\\s([A-Za-z0-9_:-]+)=")
            attrRegex.findAll(raw).forEach { match ->
                val group = match.groups[1] ?: return@forEach
                sb.setSpan(
                    ForegroundColorSpan(COLOR_TITLE.toColorInt()),
                    start + group.range.first,
                    start + group.range.last + 1,
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                )
            }

            val quoteRegex = Regex("(['\"])([^'\"]*)\\1")
            quoteRegex.findAll(raw).forEach { match ->
                sb.setSpan(
                    ForegroundColorSpan(COLOR_STRING.toColorInt()),
                    start + match.range.first,
                    start + match.range.last + 1,
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                )
            }
        }

        private fun appendHighlightedHex(raw: String) {
            raw.lines().forEachIndexed { index, line ->
                if (index > 0) sb.append("\n")
                when {
                    line.startsWith("Hex:") -> {
                        sb.appendStyled("Hex: ", COLOR_MUTED)
                        sb.appendStyled(line.removePrefix("Hex:").trimStart(), COLOR_TITLE)
                    }

                    line.startsWith("[") -> sb.appendStyled(line, COLOR_ACCENT, bold = true)
                    line.startsWith("(") -> sb.appendStyled(line, COLOR_MUTED)
                    else -> sb.appendStyled(line, COLOR_TEXT)
                }
            }
        }
    }

    companion object {
        private const val DEFAULT_IDLE_TEXT = "Gotowy do działania..."

        private const val COLOR_TEXT = "#E6EDF3"
        private const val COLOR_MUTED = "#8B949E"
        private const val COLOR_ACCENT = "#58A6FF"
        private const val COLOR_INFO = "#79C0FF"
        private const val COLOR_TITLE = "#79C0FF"
        private const val COLOR_STRING = "#A5D6FF"
        private const val COLOR_COMMAND = "#7EE787"
        private const val COLOR_SUCCESS = "#56D364"
        private const val COLOR_WARNING = "#E3B341"
        private const val COLOR_ERROR = "#FF7B72"

        private fun SpannableStringBuilder.appendStyled(
            text: String,
            colorHex: String,
            bold: Boolean = false,
        ) {
            val start = length
            append(text)
            val color = runCatching { colorHex.toColorInt() }.getOrDefault(Color.WHITE)
            setSpan(ForegroundColorSpan(color), start, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            if (bold) {
                setSpan(StyleSpan(Typeface.BOLD), start, length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
            }
        }
    }
}
