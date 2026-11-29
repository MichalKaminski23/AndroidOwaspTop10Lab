package pl.polsl.owasplab.m9_datastorage

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import pl.polsl.owasplab.databinding.ActivityM9DataStorageBinding
import pl.polsl.owasplab.utils.LabConsole
import pl.polsl.owasplab.utils.hideKeyboard
import pl.polsl.owasplab.utils.setupModuleHeader

// M9
class M9DataStorageActivity : AppCompatActivity() {

    private lateinit var binding: ActivityM9DataStorageBinding
    private lateinit var console: LabConsole
    private val dataStorageClient by lazy { DataStorageClientFactory.create(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityM9DataStorageBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupModuleHeader(
            header = binding.header,
            title = "M9: Insecure Data Storage",
            subtitle = "Niezabezpieczone vs szyfrowane przechowywanie danych (SharedPreferences & Pliki).",
            contentView = binding.contentContainer,
        )

        console = LabConsole(this, binding.consoleCard)

        binding.btnSave.setOnClickListener {
            hideKeyboard()
            val username = binding.etUsername.text.toString().trim()
            val token = binding.etToken.text.toString().trim()
            val secret = binding.etSecretNote.text.toString().trim()

            console.loading("Zapisywanie danych na dysku...")
            lifecycleScope.launch {
                try {
                    dataStorageClient.saveData(UserData(username, token, secret))
                    console.render(LabConsole.State.SUCCESS, badgeText = "ZAPISANO") {
                        heading("Zapisano dane w magazynie aplikacji", "#56D364")
                        spacer()
                        bullet("Użytkownik", username)
                        bullet("Token", token)
                        bullet("Notatka w pliku", secret)
                        spacer()
                        note("Kliknij '3. Zbadaj pliki', aby sprawdzić postać fizyczną danych na dysku.")
                    }
                } catch (e: Exception) {
                    console.error("Błąd zapisu", e.message, badgeText = "BŁĄD ZAPISU")
                }
            }
        }

        binding.btnRead.setOnClickListener {
            hideKeyboard()
            console.loading("Odczytywanie danych przez DataStorageClient...")
            lifecycleScope.launch {
                try {
                    val data = dataStorageClient.readData()
                    if (data == null) {
                        console.info(
                            title = "Brak zapisanych danych",
                            body = "Magazyn aplikacji jest obecnie pusty.",
                            badgeText = "PUSTY"
                        )
                    } else {
                        console.render(LabConsole.State.SUCCESS, badgeText = "ODCZYTANO") {
                            heading("Odczytano dane w aplikacji", "#56D364")
                            spacer()
                            bullet("Użytkownik", data.username)
                            bullet("Token", data.token)
                            bullet("Notatka w pliku", data.secretNote)
                        }
                    }
                } catch (e: Exception) {
                    console.error("Błąd odczytu", e.message, badgeText = "BŁĄD ODCZYTU")
                }
            }
        }

        binding.btnDump.setOnClickListener {
            hideKeyboard()
            console.loading("Odczyt fizycznych plików z $packageName...")
            lifecycleScope.launch {
                try {
                    val dump = dataStorageClient.getStorageDump()
                    console.render(LabConsole.State.DUMP, badgeText = "RAW DISK") {
                        title("FIZYCZNA ZAWARTOŚĆ MAGAZYNU")

                        section("1. SharedPreferences")
                        field("Ścieżka", dump.sharedPrefsFilePath)
                        spacer()
                        code(dump.sharedPrefsRawContent)
                        if (dump.sharedPrefsStatus.isNotBlank()) {
                            spacer()
                            status(dump.sharedPrefsStatus, dump.sharedPrefsStatusTone)
                        }
                        if (dump.sharedPrefsNotice.isNotBlank()) {
                            note(dump.sharedPrefsNotice)
                        }

                        section("2. Plik wewnętrzny (filesDir)")
                        field("Ścieżka", dump.filesDirFilePath)
                        spacer()
                        code(dump.filesDirRawContent)

                        section("3. Podgląd terminalem ADB")
                        command("adb shell run-as $packageName cat ${dump.sharedPrefsFilePath}")
                    }
                } catch (e: Exception) {
                    console.error("Błąd inspekcji dysku", e.message, badgeText = "BŁĄD")
                }
            }
        }

        binding.btnClear.setOnClickListener {
            hideKeyboard()
            console.loading("Czyszczenie magazynu danych...")
            lifecycleScope.launch {
                try {
                    dataStorageClient.clearData()
                    console.success(
                        title = "Wyczyszczono magazyn danych",
                        body = "Usunięto wpisy SharedPreferences oraz plik z katalogu filesDir.",
                        badgeText = "WYCZYSZCZONO"
                    )
                } catch (e: Exception) {
                    console.error("Błąd czyszczenia", e.message, badgeText = "BŁĄD")
                }
            }
        }

        binding.btnAudit.setOnClickListener {
            hideKeyboard()
            console.loading("Audyt mechanizmów przechowywania danych M9...")
            lifecycleScope.launch {
                try {
                    val report = dataStorageClient.auditStorageSecurity()
                    console.render(LabConsole.State.DUMP, badgeText = "AUDYT M9") {
                        title("AUDYT BEZPIECZEŃSTWA DANYCH LOKALNYCH")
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
                    console.error("Błąd audytu M9", e.message, badgeText = "BŁĄD")
                }
            }
        }
    }
}
