package pl.polsl.owasplab.m5_communication

import android.os.Bundle
import android.widget.Button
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

        supportActionBar?.setDisplayHomeAsUpEnabled(true)
        supportActionBar?.title = "M5: Insecure Communication"

        findViewById<android.widget.ImageButton>(R.id.btnBack).setOnClickListener {
            finish()
        }

        val tvConsole = findViewById<TextView>(R.id.tvConsole)
        val btnPing = findViewById<Button>(R.id.btnPing)
        val btnLogin = findViewById<Button>(R.id.btnLogin)

        btnPing.setOnClickListener {
            tvConsole.text = "Wysyłanie zapytania..."
            scope.launch {
                try {
                    val result = networkClient.pingBackend()
                    tvConsole.text = "Odpowiedź:\n$result"
                } catch (e: Exception) {
                    tvConsole.text = "Błąd: ${e.message}"
                }
            }
        }

        btnLogin.setOnClickListener {
            tvConsole.text = "Próba logowania..."
            scope.launch {
                try {
                    val result = networkClient.testLogin("admin", "admin123")
                    tvConsole.text = "Wynik:\n$result"
                } catch (e: Exception) {
                    tvConsole.text = "Błąd: ${e.message}"
                }
            }
        }
    }

    override fun onSupportNavigateUp(): Boolean {
        finish()
        return true
    }
}
