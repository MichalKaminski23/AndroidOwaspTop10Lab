package pl.polsl.owasplab.m5_communication

import android.os.Bundle
import android.view.View
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import org.json.JSONObject
import pl.polsl.owasplab.databinding.ActivityM5CommunicationBinding
import pl.polsl.owasplab.utils.hideKeyboard
import pl.polsl.owasplab.utils.setupModuleHeader

// M5
class M5CommunicationActivity : AppCompatActivity() {

    private lateinit var binding: ActivityM5CommunicationBinding
    private val networkClient by lazy { NetworkClientFactory.create(this) }
    private var lastAuthToken: String = ""

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityM5CommunicationBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupModuleHeader(
            header = binding.header,
            title = "M5: Insecure Communication",
            subtitle = "Test komunikacji HTTP vs HTTPS z SSL Pinningiem i inspekcją w Burp Suite i Wireshark."
        )

        val console = binding.consoleCard.tvConsole

        if (networkClient.supportsPinningControl) {
            binding.switchPinning.visibility = View.VISIBLE
            binding.switchPinning.isChecked = networkClient.isPinningEnabled
            binding.switchPinning.setOnCheckedChangeListener { _, isChecked ->
                networkClient.isPinningEnabled = isChecked
                console.text = if (isChecked) {
                    "[TRYB] Certificate Pinning WŁĄCZONY – połączenie ufa wyłącznie przypiętemu certyfikatowi serwera (Burp Suite zablokowany)."
                } else {
                    "[TRYB] Certificate Pinning WYŁĄCZONY – w buildzie debug aplikacja respektuje debug-overrides (możliwa inspekcja HTTPS w Burp Suite)."
                }
            }
        }

        binding.btnPing.setOnClickListener {
            hideKeyboard()
            console.text = "Wysyłanie zapytania (/api/health)..."
            lifecycleScope.launch {
                try {
                    val result = networkClient.pingBackend()
                    val label = if (result.isSuccessful) "SUKCES" else "BŁĄD SERWERA"
                    console.text = """
                        [$label (HTTP ${result.code})] Odpowiedź z serwera:
                        ${result.body}
                    """.trimIndent()
                } catch (e: Exception) {
                    console.text = """
                        [BŁĄD POŁĄCZENIA]
                        ${e.javaClass.simpleName}: ${e.message}
                    """.trimIndent()
                }
            }
        }

        binding.btnLogin.setOnClickListener {
            hideKeyboard()
            val user = binding.etUsername.text.toString().trim()
            val pass = binding.etPassword.text.toString()

            console.text = "Wysyłanie zapytania logowania dla '$user'..."
            lifecycleScope.launch {
                try {
                    val result = networkClient.testLogin(user, pass)
                    if (result.isSuccessful) {
                        lastAuthToken = runCatching {
                            JSONObject(result.body).optString("token", "")
                        }.getOrDefault("")

                        console.text = """
                            [SUKCES (HTTP ${result.code})] Wynik logowania:
                            ${result.body}

                            Token zapisany w sesji – możesz teraz kliknąć 'Pobierz dane konta (/account)', aby przetestować przesyłanie nagłówka Authorization: Bearer.
                        """.trimIndent()
                    } else {
                        lastAuthToken = ""
                        console.text = """
                            [ODMOWA / BŁĄD (HTTP ${result.code})] Odpowiedź serwera:
                            ${result.body}
                        """.trimIndent()
                    }
                } catch (e: Exception) {
                    lastAuthToken = ""
                    console.text = """
                        [BŁĄD LOGOWANIA / TLS]
                        ${e.javaClass.simpleName}: ${e.message}
                    """.trimIndent()
                }
            }
        }

        binding.btnAccount.setOnClickListener {
            hideKeyboard()
            val tokenInfo =
                if (lastAuthToken.isBlank()) "(brak tokenu – oczekiwane HTTP 401)" else "Bearer $lastAuthToken"
            console.text =
                "Wysyłanie zapytania GET /api/user/account...\nNagłówek Authorization: $tokenInfo"
            lifecycleScope.launch {
                try {
                    val result = networkClient.fetchAccount(lastAuthToken)
                    val label = if (result.isSuccessful) "SUKCES" else "ODMOWA / BŁĄD"
                    console.text = """
                        [$label (HTTP ${result.code})] Dane konta:
                        ${result.body}
                    """.trimIndent()
                } catch (e: Exception) {
                    console.text = """
                        [BŁĄD POŁĄCZENIA / TLS]
                        ${e.javaClass.simpleName}: ${e.message}
                    """.trimIndent()
                }
            }
        }
    }
}
