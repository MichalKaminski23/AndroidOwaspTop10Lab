package pl.polsl.owasplab.m4_validation

import android.content.Intent
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import pl.polsl.owasplab.databinding.ActivityM4ValidationBinding
import pl.polsl.owasplab.utils.LabConsole
import pl.polsl.owasplab.utils.hideKeyboard
import pl.polsl.owasplab.utils.setupModuleHeader

// M4
class M4ValidationActivity : AppCompatActivity() {

    private lateinit var binding: ActivityM4ValidationBinding
    private lateinit var console: LabConsole
    private val validationClient by lazy { ValidationClientFactory.create(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityM4ValidationBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupModuleHeader(
            header = binding.header,
            title = "M4: Insufficient Input/Output Validation",
            subtitle = "SQL Injection w SQLite, WebView XSS/JS Bridge, Intent Redirection i walidacja API.",
            contentView = binding.contentContainer,
        )

        console = LabConsole(this, binding.consoleCard)

        binding.btnSqlSearch.setOnClickListener {
            hideKeyboard()
            val ownerQuery = binding.etSqlAuthor.text.toString()
            console.loading("Wykonywanie zapytania SQLite dla wejścia '$ownerQuery'...")
            lifecycleScope.launch {
                try {
                    val result = validationClient.searchNotes(ownerQuery)
                    val leakedPrivate = result.records.any { it.isPrivate }
                    val state = when {
                        leakedPrivate || result.isVulnerableQuery && result.records.isNotEmpty() && ownerQuery.contains("'") ->
                            LabConsole.State.WARNING
                        result.inputRejected -> LabConsole.State.SUCCESS
                        result.isVulnerableQuery -> LabConsole.State.WARNING
                        else -> LabConsole.State.SUCCESS
                    }
                    val badge = when {
                        leakedPrivate -> "SQLI WYCIEK!"
                        result.inputRejected -> "ODRZUCONO"
                        result.isVulnerableQuery -> "RAW SQL"
                        else -> "PARAMETRYZOWANE"
                    }

                    console.render(state, badgeText = badge) {
                        heading(
                            text = if (leakedPrivate) {
                                "Wykryto SQL Injection — ujawniono prywatne rekordy!"
                            } else if (result.inputRejected) {
                                "Walidacja wejścia zablokowała podejrzany ciąg"
                            } else {
                                "Wynik wyszukiwania w lokalnej bazie SQLite"
                            },
                            colorHex = if (state == LabConsole.State.SUCCESS) "#56D364" else "#E3B341",
                        )
                        spacer()
                        field("Liczba zwróconych rekordów", result.records.size.toString())
                        status(
                            text = result.assessment,
                            tone = if (state == LabConsole.State.SUCCESS) LabConsole.StatusTone.SUCCESS else LabConsole.StatusTone.DANGER,
                        )
                        section("Zapytanie SQL")
                        code(result.executedQuery)
                        if (result.records.isNotEmpty()) {
                            section("Zwrócone wiersze z tabeli notes")
                            result.records.forEach { row ->
                                val tag = if (row.isPrivate) "TAJNY" else "PUBLICZNY"
                                bullet(
                                    label = "#${row.id} [${row.owner}] $tag",
                                    value = "${row.title}: ${row.content}" +
                                        (row.secretFlag?.let { " | SEKRET=$it" } ?: ""),
                                    valueColorHex = if (row.isPrivate) "#FF7B72" else "#E6EDF3",
                                )
                            }
                        }
                        if (!result.sqlInjectionHint.isNullOrBlank()) {
                            section("Wskazówka badawcza")
                            note(result.sqlInjectionHint)
                        }
                    }
                } catch (e: Exception) {
                    console.error(
                        title = "Błąd zapytania SQLite (${e.javaClass.simpleName})",
                        details = e.message,
                        badgeText = "BŁĄD SQL",
                    )
                }
            }
        }

        binding.btnWebPreview.setOnClickListener {
            hideKeyboard()
            val payload = binding.etWebComment.text.toString()
            val intent = Intent(this, M4WebViewActivity::class.java)
                .putExtra(M4WebViewActivity.EXTRA_USER_INPUT, payload)
            startActivity(intent)
        }

        binding.btnIntentRedirect.setOnClickListener {
            hideKeyboard()
            val trampolineIntent = validationClient.buildIntentRedirectDemoIntent()
            val check = validationClient.evaluateIntentRedirect(trampolineIntent)
            if (check.redirectAllowed) {
                startActivity(trampolineIntent)
            } else {
                console.render(LabConsole.State.SUCCESS, badgeText = "INTENT SANITIZER OK") {
                    heading(
                        text = check.methodSummary,
                        colorHex = "#56D364",
                    )
                    spacer()
                    field("Cel żądanego przekierowania", check.targetComponent)
                    spacer()
                    status(
                        text = check.details,
                        tone = LabConsole.StatusTone.SUCCESS,
                    )
                    section("Test wywołania przez ADB (PowerShell)")
                    command(check.adbPocCommand)
                }
            }
        }

        binding.btnApiValidation.setOnClickListener {
            hideKeyboard()
            val author = binding.etSqlAuthor.text.toString()
            val comment = binding.etWebComment.text.toString()
            console.loading("Wysyłanie danych wejściowych do endpointu M4...")
            lifecycleScope.launch {
                try {
                    val result = validationClient.sendCommentToApi(author, comment)
                    val state = when {
                        result.isVulnerableEndpoint && result.isSuccessful -> LabConsole.State.WARNING
                        !result.isVulnerableEndpoint && (result.isSuccessful || result.httpCode == 422) ->
                            LabConsole.State.SUCCESS
                        else -> LabConsole.State.INFO
                    }
                    val badge = when {
                        result.httpCode == 422 -> "HTTP 422 ODRZUCONO"
                        result.isVulnerableEndpoint -> "HTTP ${result.httpCode} (RAW)"
                        else -> "HTTP ${result.httpCode} (SAFE)"
                    }

                    console.render(state, badgeText = badge) {
                        heading(
                            text = if (result.isVulnerableEndpoint) {
                                "API M4 bez walidacji (odbicie surowego HTML)"
                            } else if (result.httpCode == 422) {
                                "API M4 odrzuciło błędny format wejścia"
                            } else {
                                "API M4 zwalidowało wejście i zakodowało wyjście"
                            },
                            colorHex = if (state == LabConsole.State.SUCCESS) "#56D364" else "#E3B341",
                        )
                        spacer()
                        field("Wysłany author", result.sentAuthor)
                        field("Wysłany comment", result.sentComment)
                        spacer()
                        status(
                            text = result.assessment,
                            tone = if (state == LabConsole.State.SUCCESS) LabConsole.StatusTone.SUCCESS else LabConsole.StatusTone.DANGER,
                        )
                        section("Odpowiedź serwera")
                        code(result.body)
                        if (!result.replayCurlCommand.isNullOrBlank()) {
                            section("Test Path Traversal / XSS w PowerShell")
                            command(result.replayCurlCommand)
                        }
                    }
                } catch (e: Exception) {
                    console.error(
                        title = "Błąd komunikacji z API M4 (${e.javaClass.simpleName})",
                        details = e.message,
                        badgeText = "BŁĄD NET/TLS",
                    )
                }
            }
        }

        binding.btnAuditValidation.setOnClickListener {
            hideKeyboard()
            console.loading("Audyt mechanizmów walidacji wejścia/wyjścia M4...")
            lifecycleScope.launch {
                try {
                    val report = validationClient.auditValidationSecurity()
                    console.render(LabConsole.State.DUMP, badgeText = "AUDYT M4") {
                        title("AUDYT WALIDACJI WEJŚCIA I WYJŚCIA")
                        spacer()
                        status(
                            text = report.summary,
                            tone = if (report.isSecure) LabConsole.StatusTone.SUCCESS else LabConsole.StatusTone.DANGER,
                        )
                        report.items.forEachIndexed { index, item ->
                            section("${index + 1}. ${item.area}")
                            field("Mechanizm", item.finding)
                            field(
                                label = "Status",
                                value = item.statusLabel,
                                valueColorHex = if (item.isRisky) "#FF7B72" else "#7EE787",
                            )
                            note(item.detail)
                        }
                        section("Wskazówka badawcza")
                        note(report.analysisHint)
                    }
                } catch (e: Exception) {
                    console.error("Błąd audytu M4", e.message, badgeText = "BŁĄD")
                }
            }
        }
    }
}
