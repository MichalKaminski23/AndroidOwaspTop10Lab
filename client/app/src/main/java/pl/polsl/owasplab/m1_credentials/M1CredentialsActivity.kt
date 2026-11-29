package pl.polsl.owasplab.m1_credentials

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import pl.polsl.owasplab.databinding.ActivityM1CredentialsBinding
import pl.polsl.owasplab.utils.LabConsole
import pl.polsl.owasplab.utils.hideKeyboard
import pl.polsl.owasplab.utils.setupModuleHeader

// M1
class M1CredentialsActivity : AppCompatActivity() {

    private lateinit var binding: ActivityM1CredentialsBinding
    private lateinit var console: LabConsole
    private val credentialClient by lazy { CredentialClientFactory.create(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityM1CredentialsBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupModuleHeader(
            header = binding.header,
            title = "M1: Improper Credential Usage",
            subtitle = "Twardo zakodowane klucze API i backdoory w APK vs dynamiczne tokeny i Keystore.",
            contentView = binding.contentContainer,
        )

        console = LabConsole(this, binding.consoleCard)

        binding.btnAuthenticate.setOnClickListener {
            hideKeyboard()
            val username = binding.etUsername.text.toString().trim()
            val password = binding.etPassword.text.toString()

            console.loading("Uwierzytelnianie '$username'...")
            lifecycleScope.launch {
                try {
                    val result = credentialClient.authenticate(username, password)
                    if (result.success) {
                        val badge = when {
                            result.isBackdoor -> "BACKDOOR!"
                            result.httpCode != null -> "HTTP ${result.httpCode}"
                            else -> "SUKCES"
                        }
                        val state = if (result.isBackdoor) LabConsole.State.WARNING else LabConsole.State.SUCCESS
                        console.render(state, badgeText = badge) {
                            heading(
                                text = result.methodLabel,
                                colorHex = if (result.isBackdoor) "#E3B341" else "#56D364",
                            )
                            spacer()
                            if (result.tokenPreview.isNotBlank()) {
                                field("Token", result.tokenPreview)
                                spacer()
                            }
                            code(result.message)
                        }
                    } else {
                        console.warning(
                            title = result.methodLabel,
                            body = result.message,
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

        binding.btnCallService.setOnClickListener {
            hideKeyboard()
            console.loading("Wywołanie chronionego endpointu serwisowego M1...")
            lifecycleScope.launch {
                try {
                    val result = credentialClient.callServiceApi()
                    val state = if (result.isSuccessful) LabConsole.State.SUCCESS else LabConsole.State.WARNING
                    console.render(state, badgeText = "HTTP ${result.code}") {
                        heading(
                            text = if (result.isSuccessful) "Odpowiedź API serwisowego" else "Odmowa dostępu",
                            colorHex = if (result.isSuccessful) "#56D364" else "#E3B341",
                        )
                        spacer()
                        field("Użyte poświadczenie", result.usedCredentialLabel)
                        spacer()
                        code(result.body)
                        if (!result.replayCurlCommand.isNullOrBlank()) {
                            section("Odtworzenie ataku poza aplikacją (PowerShell)")
                            command(result.replayCurlCommand)
                        }
                    }
                } catch (e: Exception) {
                    console.error(
                        title = "Błąd połączenia (${e.javaClass.simpleName})",
                        details = e.message,
                        badgeText = "BŁĄD NET/TLS",
                    )
                }
            }
        }

        binding.btnAudit.setOnClickListener {
            hideKeyboard()
            console.loading("Skanowanie konfiguracji poświadczeń...")
            lifecycleScope.launch {
                try {
                    val report = credentialClient.auditCredentials()
                    console.render(LabConsole.State.DUMP, badgeText = "AUDYT M1") {
                        title("AUDYT POŚWIADCZEŃ APLIKACJI")
                        spacer()
                        status(
                            text = report.summary,
                            tone = if (report.isSecure) LabConsole.StatusTone.SUCCESS else LabConsole.StatusTone.DANGER,
                        )

                        report.items.forEachIndexed { index, item ->
                            section("${index + 1}. ${item.source}")
                            field("Identyfikator", item.keyName)
                            field(
                                label = "Wartość",
                                value = item.valuePreview,
                                valueColorHex = if (report.isSecure) "#7EE787" else "#FF7B72",
                            )
                            note(item.riskNote)
                        }

                        section("Wskazówka badawcza (JADX / Logcat)")
                        note(report.analysisHint)
                    }
                } catch (e: Exception) {
                    console.error("Błąd audytu", e.message, badgeText = "BŁĄD")
                }
            }
        }

        binding.btnClear.setOnClickListener {
            hideKeyboard()
            console.loading("Czyszczenie sesji...")
            lifecycleScope.launch {
                try {
                    val msg = credentialClient.clearSession()
                    console.info(
                        title = "Wyczyszczono sesję użytkownika",
                        body = msg,
                        badgeText = "WYCZYSZCZONO",
                    )
                } catch (e: Exception) {
                    console.error("Błąd czyszczenia sesji", e.message, badgeText = "BŁĄD")
                }
            }
        }
    }
}
