package pl.polsl.owasplab.m9_datastorage

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import pl.polsl.owasplab.databinding.ActivityM9DataStorageBinding
import pl.polsl.owasplab.utils.hideKeyboard
import pl.polsl.owasplab.utils.setupModuleHeader

// M9
class M9DataStorageActivity : AppCompatActivity() {

    private lateinit var binding: ActivityM9DataStorageBinding
    private val dataStorageClient by lazy { DataStorageClientFactory.create(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityM9DataStorageBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupModuleHeader(
            header = binding.header,
            title = "M9: Insecure Data Storage",
            subtitle = "Niezabezpieczone vs szyfrowane przechowywanie danych (SharedPreferences & Pliki)."
        )

        val console = binding.consoleCard.tvConsole

        binding.btnSave.setOnClickListener {
            hideKeyboard()
            val username = binding.etUsername.text.toString().trim()
            val token = binding.etToken.text.toString().trim()
            val secret = binding.etSecretNote.text.toString().trim()

            console.text = "Zapisywanie danych na dysku..."
            lifecycleScope.launch {
                try {
                    dataStorageClient.saveData(UserData(username, token, secret))
                    console.text = """
                        [SUKCES] Zapisano dane:
                        - Użytkownik: $username
                        - Token: $token
                        - Notatka w pliku: $secret

                        Kliknij '3. Zbadaj pliki', aby sprawdzić, w jakiej postaci dane znalazły się fizycznie w systemie plików!
                    """.trimIndent()
                } catch (e: Exception) {
                    console.text = "Błąd zapisu: ${e.message}"
                }
            }
        }

        binding.btnRead.setOnClickListener {
            hideKeyboard()
            console.text = "Odczytywanie danych przez DataStorageClient..."
            lifecycleScope.launch {
                try {
                    val data = dataStorageClient.readData()
                    if (data == null) {
                        console.text = "[WYNIK] Brak zapisanych danych (magazyn jest pusty)."
                    } else {
                        console.text = """
                            [SUKCES] Odczytano dane w aplikacji:
                            - Użytkownik: ${data.username}
                            - Token: ${data.token}
                            - Notatka w pliku: ${data.secretNote}
                        """.trimIndent()
                    }
                } catch (e: Exception) {
                    console.text = "Błąd odczytu: ${e.message}"
                }
            }
        }

        binding.btnDump.setOnClickListener {
            hideKeyboard()
            console.text = "Odczyt fizycznych plików z /data/data/${packageName}..."
            lifecycleScope.launch {
                try {
                    val dump = dataStorageClient.getStorageDump()
                    console.text = """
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
                    console.text = "Błąd inspekcji dysku: ${e.message}"
                }
            }
        }

        binding.btnClear.setOnClickListener {
            hideKeyboard()
            console.text = "Czyszczenie magazynu danych..."
            lifecycleScope.launch {
                try {
                    dataStorageClient.clearData()
                    console.text =
                        "[SUKCES] Wyczyszczono SharedPreferences oraz usunięto plik z katalogu filesDir."
                } catch (e: Exception) {
                    console.text = "Błąd czyszczenia: ${e.message}"
                }
            }
        }
    }
}
