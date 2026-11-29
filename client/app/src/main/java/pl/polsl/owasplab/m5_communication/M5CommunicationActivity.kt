package pl.polsl.owasplab.m5_communication

import android.os.Bundle
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import org.json.JSONObject
import pl.polsl.owasplab.databinding.ActivityM5CommunicationBinding
import pl.polsl.owasplab.utils.LabConsole
import pl.polsl.owasplab.utils.hideKeyboard
import pl.polsl.owasplab.utils.setupModuleHeader

// M5
class M5CommunicationActivity : AppCompatActivity() {

    private lateinit var binding: ActivityM5CommunicationBinding
    private lateinit var console: LabConsole
    private val networkClient by lazy { NetworkClientFactory.create(this) }
    private var lastAuthToken: String = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityM5CommunicationBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupModuleHeader(
            header = binding.header,
            title = "M5: Insecure Communication",
            subtitle = "Test komunikacji HTTP vs HTTPS z SSL Pinningiem i inspekcją w Burp Suite i Wireshark.",
            contentView = binding.contentContainer,
        )

        console = LabConsole(this, binding.consoleCard)

        if (networkClient.supportsPinningControl) {
            binding.switchPinning.visibility = View.VISIBLE
            binding.switchPinning.isChecked = networkClient.isPinningEnabled
            binding.switchPinning.setOnCheckedChangeListener { _, isChecked ->
                networkClient.isPinningEnabled = isChecked
                if (isChecked) {
                    console.info(
                        title = "Certificate Pinning WŁĄCZONY",
                        body = "Połączenie ufa wyłącznie przypiętemu certyfikatowi serwera (Burp Suite zablokowany).",
                        badgeText = "PINNING ON"
                    )
                } else {
                    console.warning(
                        title = "Certificate Pinning WYŁĄCZONY",
                        body = "W buildzie debug aplikacja respektuje debug-overrides (możliwa inspekcja HTTPS w Burp Suite).",
                        badgeText = "PINNING OFF"
                    )
                }
            }
        }

        binding.btnPing.setOnClickListener {
            hideKeyboard()
            console.loading("Wysyłanie zapytania (/api/health)...")
            lifecycleScope.launch {
                try {
                    val result = networkClient.pingBackend()
                    if (result.isSuccessful) {
                        console.success(
                            title = "Odpowiedź z serwera",
                            body = result.body,
                            badgeText = "HTTP ${result.code}"
                        )
                    } else {
                        console.warning(
                            title = "Błąd serwera",
                            body = result.body,
                            badgeText = "HTTP ${result.code}"
                        )
                    }
                } catch (e: Exception) {
                    console.error(
                        title = "Błąd połączenia (${e.javaClass.simpleName})",
                        details = e.message,
                        badgeText = "BŁĄD TLS/NET"
                    )
                }
            }
        }

        binding.btnLogin.setOnClickListener {
            hideKeyboard()
            val user = binding.etUsername.text.toString().trim()
            val pass = binding.etPassword.text.toString()

            console.loading("Wysyłanie zapytania logowania dla '$user'...")
            lifecycleScope.launch {
                try {
                    val result = networkClient.testLogin(user, pass)
                    if (result.isSuccessful) {
                        lastAuthToken = runCatching {
                            JSONObject(result.body).optString("token", "")
                        }.getOrDefault("")

                        console.success(
                            title = "Wynik logowania",
                            body = result.body,
                            note = "Token zapisany w sesji – kliknij '3. Konto (/account)', aby przetestować nagłówek Authorization: Bearer.",
                            badgeText = "HTTP ${result.code}"
                        )
                    } else {
                        lastAuthToken = ""
                        console.warning(
                            title = "Odmowa / błąd logowania",
                            body = result.body,
                            badgeText = "HTTP ${result.code}"
                        )
                    }
                } catch (e: Exception) {
                    lastAuthToken = ""
                    console.error(
                        title = "Błąd logowania / TLS (${e.javaClass.simpleName})",
                        details = e.message,
                        badgeText = "BŁĄD TLS/NET"
                    )
                }
            }
        }

        binding.btnAccount.setOnClickListener {
            hideKeyboard()
            val tokenInfo = if (lastAuthToken.isBlank()) {
                "(brak tokenu – oczekiwane HTTP 401)"
            } else {
                "Bearer $lastAuthToken"
            }
            console.loading("Wysyłanie GET /api/m5/user/account...\nAuthorization: $tokenInfo")
            lifecycleScope.launch {
                try {
                    val result = networkClient.fetchAccount(lastAuthToken)
                    if (result.isSuccessful) {
                        console.success(
                            title = "Dane konta",
                            body = result.body,
                            badgeText = "HTTP ${result.code}"
                        )
                    } else {
                        console.warning(
                            title = "Odmowa / błąd dostępu",
                            body = result.body,
                            badgeText = "HTTP ${result.code}"
                        )
                    }
                } catch (e: Exception) {
                    console.error(
                        title = "Błąd połączenia / TLS (${e.javaClass.simpleName})",
                        details = e.message,
                        badgeText = "BŁĄD TLS/NET"
                    )
                }
            }
        }

        binding.btnAudit.setOnClickListener {
            hideKeyboard()
            console.loading("Audyt konfiguracji komunikacji sieciowej M5...")
            lifecycleScope.launch {
                try {
                    val report = networkClient.auditCommunicationSecurity()
                    console.render(LabConsole.State.DUMP, badgeText = "AUDYT M5") {
                        title("AUDYT BEZPIECZEŃSTWA KOMUNIKACJI")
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
                    console.error("Błąd audytu M5", e.message, badgeText = "BŁĄD")
                }
            }
        }
    }
}
