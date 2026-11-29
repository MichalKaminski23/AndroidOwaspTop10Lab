package pl.polsl.owasplab.m3_auth

import android.content.Intent
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import pl.polsl.owasplab.databinding.ActivityM3AuthBinding
import pl.polsl.owasplab.utils.LabConsole
import pl.polsl.owasplab.utils.hideKeyboard
import pl.polsl.owasplab.utils.setupModuleHeader

// M3
class M3AuthActivity : AppCompatActivity() {

    private lateinit var binding: ActivityM3AuthBinding
    private lateinit var console: LabConsole
    private val authClient by lazy { AuthClientFactory.create(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityM3AuthBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupModuleHeader(
            header = binding.header,
            title = "M3: Insecure Authentication/Authorization",
            subtitle = "Lokalny PIN, bypass Activity, brute-force, BOLA/IDOR oraz RBAC.",
            contentView = binding.contentContainer,
        )

        console = LabConsole(this, binding.consoleCard)

        binding.btnLogin.setOnClickListener {
            hideKeyboard()
            val username = binding.etUsername.text.toString().trim()
            val password = binding.etPassword.text.toString()
            val pin = binding.etPin.text.toString().trim()

            console.loading("Uwierzytelnianie '$username' z weryfikacją PIN...")
            lifecycleScope.launch {
                try {
                    val result = authClient.loginWithPin(username, password, pin)
                    if (result.success) {
                        val state = if (result.isWeakFlow) LabConsole.State.WARNING else LabConsole.State.SUCCESS
                        val badge = result.httpCode?.let { "HTTP $it" } ?: "SUKCES"
                        console.render(state, badgeText = badge) {
                            heading(
                                text = result.methodLabel,
                                colorHex = if (result.isWeakFlow) "#E3B341" else "#56D364",
                            )
                            spacer()
                            field("Użytkownik", "${result.username} (rola: ${result.role})")
                            field("Token", result.tokenPreview)
                            note(result.localPinCheckSummary)
                            section("Odpowiedź serwera")
                            code(result.message)
                        }
                    } else {
                        console.warning(
                            title = result.methodLabel,
                            body = result.message,
                            note = result.localPinCheckSummary,
                            badgeText = result.httpCode?.let { "HTTP $it" } ?: "ODMOWA",
                        )
                    }
                } catch (e: Exception) {
                    console.error(
                        title = "Błąd uwierzytelniania (${e.javaClass.simpleName})",
                        details = e.message,
                        badgeText = "BŁĄD NET/TLS",
                    )
                }
            }
        }

        binding.btnReadDoc.setOnClickListener {
            hideKeyboard()
            val docId = binding.etDocId.text.toString().trim().toIntOrNull() ?: 101
            console.loading("Pobieranie dokumentu #$docId (test BOLA / IDOR)...")
            lifecycleScope.launch {
                try {
                    val result = authClient.accessDocument(docId)
                    val state = when {
                        (result.isSuccessful && result.replayCurlCommand != null) -> LabConsole.State.WARNING
                        result.isSuccessful -> LabConsole.State.SUCCESS
                        result.httpCode == 403 -> LabConsole.State.SUCCESS
                        else -> LabConsole.State.WARNING
                    }
                    val badge = if (result.httpCode == 403) "HTTP 403 ZABLOKOWANO" else "HTTP ${result.httpCode}"
                    console.render(state, badgeText = badge) {
                        heading(
                            text = "Dostęp do dokumentu #${result.docId}",
                            colorHex = if (state == LabConsole.State.SUCCESS) "#56D364" else "#E3B341",
                        )
                        spacer()
                        field("Aktywne konto", result.usedAccount)
                        spacer()
                        status(
                            text = result.assessment,
                            tone = if (state == LabConsole.State.SUCCESS) LabConsole.StatusTone.SUCCESS else LabConsole.StatusTone.DANGER,
                        )
                        section("Odpowiedź serwera")
                        code(result.body)
                        if (!result.replayCurlCommand.isNullOrBlank()) {
                            section("Odtworzenie BOLA w PowerShell")
                            command(result.replayCurlCommand)
                        }
                    }
                } catch (e: Exception) {
                    console.error(
                        title = "Błąd pobierania dokumentu (${e.javaClass.simpleName})",
                        details = e.message,
                        badgeText = "BŁĄD NET/TLS",
                    )
                }
            }
        }

        binding.btnAdminAction.setOnClickListener {
            hideKeyboard()
            console.loading("Wykonywanie operacji administracyjnej (test RBAC / EoP)...")
            lifecycleScope.launch {
                try {
                    val result = authClient.executeAdminAction("export_audit_logs")
                    val state = when {
                        (result.isSuccessful && result.replayCurlCommand != null) -> LabConsole.State.WARNING
                        result.isSuccessful -> LabConsole.State.SUCCESS
                        result.httpCode == 403 -> LabConsole.State.SUCCESS
                        else -> LabConsole.State.WARNING
                    }
                    val badge = if (result.httpCode == 403) "HTTP 403 RBAC" else "HTTP ${result.httpCode}"
                    console.render(state, badgeText = badge) {
                        heading(
                            text = "Operacja administracyjna (export_audit_logs)",
                            colorHex = if (state == LabConsole.State.SUCCESS) "#56D364" else "#E3B341",
                        )
                        spacer()
                        field("Aktywne konto", result.usedAccount)
                        if (!result.sentRoleHeader.isNullOrBlank()) {
                            field("Nagłówek X-User-Role", result.sentRoleHeader)
                        }
                        spacer()
                        status(
                            text = result.assessment,
                            tone = if (state == LabConsole.State.SUCCESS) LabConsole.StatusTone.SUCCESS else LabConsole.StatusTone.DANGER,
                        )
                        section("Odpowiedź serwera")
                        code(result.body)
                        if (!result.replayCurlCommand.isNullOrBlank()) {
                            section("Odtworzenie EoP w PowerShell")
                            command(result.replayCurlCommand)
                        }
                    }
                } catch (e: Exception) {
                    console.error(
                        title = "Błąd akcji administracyjnej (${e.javaClass.simpleName})",
                        details = e.message,
                        badgeText = "BŁĄD NET/TLS",
                    )
                }
            }
        }

        binding.btnAuditAuth.setOnClickListener {
            hideKeyboard()
            console.loading("Analiza mechanizmów uwierzytelniania i autoryzacji M3...")
            lifecycleScope.launch {
                try {
                    val report = authClient.auditAuthSecurity()
                    console.render(LabConsole.State.DUMP, badgeText = "AUDYT M3") {
                        title("AUDYT UWIERZYTELNIANIA I AUTORYZACJI")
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
                    console.error("Błąd audytu M3", e.message, badgeText = "BŁĄD")
                }
            }
        }

        binding.btnOpenVault.setOnClickListener {
            hideKeyboard()
            console.loading("Sprawdzanie dostępu do chronionego panelu M3...")
            lifecycleScope.launch {
                try {
                    val result = authClient.canOpenVaultFromUi()
                    if (result.accessGranted) {
                        val intent = Intent(this@M3AuthActivity, M3ProtectedVaultActivity::class.java)
                            .putExtra(M3ProtectedVaultActivity.EXTRA_FROM_AUTH_UI, true)
                        startActivity(intent)
                    } else {
                        console.render(
                            state = if (result.isManifestExported) LabConsole.State.WARNING else LabConsole.State.INFO,
                            badgeText = if (result.isManifestExported) "BYPASS MOŻLIWY!" else "ODMOWA UI",
                        ) {
                            heading(
                                text = result.authStateLabel,
                                colorHex = if (result.isManifestExported) "#E3B341" else "#79C0FF",
                            )
                            spacer()
                            status(
                                text = result.assessment,
                                tone = if (result.isManifestExported) LabConsole.StatusTone.DANGER else LabConsole.StatusTone.INFO,
                            )
                            if (!result.adbBypassCommand.isNullOrBlank()) {
                                section("Test obejścia przez ADB (PowerShell)")
                                command(result.adbBypassCommand)
                            }
                        }
                    }
                } catch (e: Exception) {
                    console.error("Błąd otwierania sejfu M3", e.message, badgeText = "BŁĄD")
                }
            }
        }
    }
}
