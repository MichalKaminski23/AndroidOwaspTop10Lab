package pl.polsl.owasplab.m4_validation

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import pl.polsl.owasplab.databinding.ActivityM4InternalSecretBinding
import pl.polsl.owasplab.utils.LabConsole
import pl.polsl.owasplab.utils.setupModuleHeader

// M4: Prywatna aktywność (android:exported="false" w obu wariantach) osiągalna w vulnerable przez Intent Redirection
class M4InternalSecretActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_ATTACKER_NOTE = "extra_attacker_note"
    }

    private lateinit var binding: ActivityM4InternalSecretBinding
    private lateinit var console: LabConsole

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityM4InternalSecretBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupModuleHeader(
            header = binding.header,
            title = "M4: Wewnętrzny Panel (exported=false)",
            subtitle = "Prywatny komponent otwarty pośrednio w wyniku podatności Intent Redirection.",
            contentView = binding.contentContainer,
        )

        console = LabConsole(this, binding.consoleCard)
        val attackerNote = intent.getStringExtra(EXTRA_ATTACKER_NOTE) ?: "(brak)"
        val hasUriGrantFlag =
            (intent.flags and android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION) != 0

        console.render(LabConsole.State.WARNING, badgeText = "INTENT REDIRECTION!") {
            heading(
                text = "Otwarto nieeksportowany komponent M4InternalSecretActivity!",
                colorHex = "#E3B341",
            )
            spacer()
            field("android:exported", "false (niedostępny bezpośrednio spoza aplikacji)")
            field("FLAG_GRANT_READ_URI_PERMISSION", hasUriGrantFlag.toString())
            field("Parametr przekazany przez atakującego", attackerNote)
            spacer()
            status(
                text = "PODATNOŚĆ M4: Eksportowana trampolina M4RedirectTrampolineActivity wywołała startActivity() " +
                        "na niezweryfikowanym zagnieżdżonym Intencie, omijając blokadę android:exported=\"false\"!",
                tone = LabConsole.StatusTone.DANGER,
            )
            section("Wrażliwe dane wewnętrznego modułu")
            code(
                "INTERNAL_DIAGNOSTIC_TOKEN=M4_PRIVATE_COMPONENT_TOKEN_991\n" +
                        "ADMIN_SYNC_ENDPOINT=/internal/v2/reconcile",
            )
            section("PoC wywołania ataku z zewnątrz przez ADB (PowerShell)")
            command(
                "adb shell am start -n $packageName/pl.polsl.owasplab.m4_validation.M4RedirectTrampolineActivity " +
                        "--es extra_target_class pl.polsl.owasplab.m4_validation.M4InternalSecretActivity " +
                        "--es extra_attacker_note ADB_REDIRECT_POC",
            )
        }
    }
}
