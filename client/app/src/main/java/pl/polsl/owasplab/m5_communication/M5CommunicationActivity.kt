package pl.polsl.owasplab.m5_communication

import android.os.Bundle
import android.widget.Button
import android.widget.EditText
import android.widget.ImageButton
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import pl.polsl.owasplab.R

// M5
class M5CommunicationActivity : AppCompatActivity() {

    private val networkClient by lazy { NetworkClientFactory.create(this) }
    private val scope = CoroutineScope(Dispatchers.Main)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_m5_communication)

        findViewById<ImageButton>(R.id.btnBack).setOnClickListener {
            finish()
        }
        findViewById<TextView>(R.id.tvHeaderTitle).text = "M5: Insecure Communication"
        findViewById<TextView>(R.id.tvHeaderSubtitle).text =
            "Test komunikacji HTTP vs HTTPS z SSL Pinningiem i inspekcją w Burp Suite i Wireshark."

        val etUsername = findViewById<EditText>(R.id.etUsername)
        val etPassword = findViewById<EditText>(R.id.etPassword)
        val tvConsole = findViewById<TextView>(R.id.tvConsole)
        val btnPing = findViewById<Button>(R.id.btnPing)
        val btnLogin = findViewById<Button>(R.id.btnLogin)

        btnPing.setOnClickListener {
            tvConsole.text = "Wysyłanie zapytania (/api/health)..."
            scope.launch {
                try {
                    val result = networkClient.pingBackend()
                    tvConsole.text = """
                        [SUKCES] Odpowiedź z serwera:
                        $result
                    """.trimIndent()
                } catch (e: Exception) {
                    tvConsole.text = """
                        [BŁĄD POŁĄCZENIA]
                        ${e.javaClass.simpleName}: ${e.message}
                    """.trimIndent()
                }
            }
        }

        btnLogin.setOnClickListener {
            val user = etUsername.text.toString().trim()
            val pass = etPassword.text.toString()

            tvConsole.text = "Wysyłanie zapytania logowania dla '$user'..."
            scope.launch {
                try {
                    val result = networkClient.testLogin(user, pass)
                    tvConsole.text = """
                        [SUKCES] Wynik logowania:
                        $result

                        Wskazówka:
                        - W wariancie vulnerable: zobacz w Wiresharku / Burpie login '$user' i hasło '$pass' wysłane jawnym tekstem!
                        - W wariancie secure: transmisja jest zaszyfrowana TLS i chroniona certyfikatem.
                    """.trimIndent()
                } catch (e: Exception) {
                    tvConsole.text = """
                        [BŁĄD LOGOWANIA / TLS]
                        ${e.javaClass.simpleName}: ${e.message}
                    """.trimIndent()
                }
            }
        }
    }
}
