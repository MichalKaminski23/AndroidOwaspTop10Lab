package pl.polsl.owasplab.m9_datastorage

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

// M9
class M9DataStorageActivity : AppCompatActivity() {

    private val dataStorageClient by lazy { DataStorageClientFactory.create(this) }
    private val scope = CoroutineScope(Dispatchers.Main)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_m9_data_storage)

        findViewById<ImageButton>(R.id.btnBack).setOnClickListener {
            finish()
        }
        findViewById<TextView>(R.id.tvHeaderTitle).text = "M9: Insecure Data Storage"
        findViewById<TextView>(R.id.tvHeaderSubtitle).text =
            "Niezabezpieczone vs szyfrowane przechowywanie danych (SharedPreferences & Pliki)."

        val etUsername = findViewById<EditText>(R.id.etUsername)
        val etToken = findViewById<EditText>(R.id.etToken)
        val etSecretNote = findViewById<EditText>(R.id.etSecretNote)
        val tvConsole = findViewById<TextView>(R.id.tvConsole)

        val btnSave = findViewById<Button>(R.id.btnSave)
        val btnRead = findViewById<Button>(R.id.btnRead)
        val btnDump = findViewById<Button>(R.id.btnDump)
        val btnClear = findViewById<Button>(R.id.btnClear)

        btnSave.setOnClickListener {
            val username = etUsername.text.toString().trim()
            val token = etToken.text.toString().trim()
            val secret = etSecretNote.text.toString().trim()

            tvConsole.text = "Zapisywanie danych na dysku..."
            scope.launch {
                try {
                    dataStorageClient.saveData(UserData(username, token, secret))
                    tvConsole.text = """
                        [SUKCES] Zapisano dane:
                        - Użytkownik: $username
                        - Token: $token
                        - Notatka w pliku: $secret

                        Kliknij '3. Zbadaj pliki', aby sprawdzić, w jakiej postaci dane znalazły się fizycznie w systemie plików!
                    """.trimIndent()
                } catch (e: Exception) {
                    tvConsole.text = "Błąd zapisu: ${e.message}"
                }
            }
        }

        btnRead.setOnClickListener {
            tvConsole.text = "Odczytywanie danych przez DataStorageClient..."
            scope.launch {
                try {
                    val data = dataStorageClient.readData()
                    if (data == null) {
                        tvConsole.text = "[WYNIK] Brak zapisanych danych (magazyn jest pusty)."
                    } else {
                        tvConsole.text = """
                            [SUKCES] Odczytano dane w aplikacji:
                            - Użytkownik: ${data.username}
                            - Token: ${data.token}
                            - Notatka w pliku: ${data.secretNote}
                        """.trimIndent()
                    }
                } catch (e: Exception) {
                    tvConsole.text = "Błąd odczytu: ${e.message}"
                }
            }
        }

        btnDump.setOnClickListener {
            tvConsole.text = "Odczyt fizycznych plików z /data/data/${packageName}..."
            scope.launch {
                try {
                    val dump = dataStorageClient.getStorageDump()
                    tvConsole.text = """
                        === FIZYCZNA ZAWARTOŚĆ MAGAZYNU (RAW DISK) ===

                        [1] SharedPreferences:
                        Ścieżka: ${dump.sharedPrefsFilePath}
                        Zawartość surowa:
                        ${dump.sharedPrefsRawContent}

                        -----------------------------------------------
                        [2] Plik wewnętrzny:
                        Ścieżka: ${dump.filesDirFilePath}
                        Zawartość surowa:
                        ${dump.filesDirRawContent}

                        -----------------------------------------------
                        Podgląd terminalem ADB:
                        adb shell run-as $packageName cat ${dump.sharedPrefsFilePath}
                    """.trimIndent()
                } catch (e: Exception) {
                    tvConsole.text = "Błąd inspekcji dysku: ${e.message}"
                }
            }
        }

        btnClear.setOnClickListener {
            tvConsole.text = "Czyszczenie magazynu danych..."
            scope.launch {
                try {
                    dataStorageClient.clearData()
                    tvConsole.text = "[SUKCES] Wyczyszczono SharedPreferences oraz usunięto plik z katalogu filesDir."
                } catch (e: Exception) {
                    tvConsole.text = "Błąd czyszczenia: ${e.message}"
                }
            }
        }
    }
}
