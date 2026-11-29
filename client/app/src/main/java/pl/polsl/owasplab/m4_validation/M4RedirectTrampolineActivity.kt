package pl.polsl.owasplab.m4_validation

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import pl.polsl.owasplab.databinding.ActivityM4RedirectTrampolineBinding
import pl.polsl.owasplab.utils.LabConsole
import pl.polsl.owasplab.utils.setupModuleHeader

// M4: Eksportowany router/trampolina Intentów — w wariancie vulnerable podatny na Intent Redirection
class M4RedirectTrampolineActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_NEXT_INTENT = "extra_next_intent"
        const val EXTRA_REDIRECT_URI = "extra_redirect_uri"
        const val EXTRA_TARGET_CLASS = "extra_target_class"
    }

    private lateinit var binding: ActivityM4RedirectTrampolineBinding
    private lateinit var console: LabConsole
    private val validationClient by lazy { ValidationClientFactory.create(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityM4RedirectTrampolineBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupModuleHeader(
            header = binding.header,
            title = "M4: Trampolina Intentów",
            subtitle = "Weryfikacja zagnieżdżonego Intentu (Intent Redirection vs IntentSanitizer).",
            contentView = binding.contentContainer,
        )

        console = LabConsole(this, binding.consoleCard)
        val result = validationClient.evaluateIntentRedirect(intent)

        if (result.redirectAllowed && result.launchIntent != null) {
            try {
                startActivity(result.launchIntent)
                finish()
                return
            } catch (e: Exception) {
                console.error(
                    title = "Błąd przekierowania Intentu (${e.javaClass.simpleName})",
                    details = e.message,
                    badgeText = "BŁĄD INTENT",
                )
                return
            }
        }

        val state = if (result.isVulnerabilityTriggered) {
            LabConsole.State.WARNING
        } else {
            LabConsole.State.SUCCESS
        }
        val badge = if (result.isVulnerabilityTriggered) "PODATNA TRAMPOLINA" else "INTENT SANITIZER OK"

        console.render(state, badgeText = badge) {
            heading(
                text = result.methodSummary,
                colorHex = if (state == LabConsole.State.SUCCESS) "#56D364" else "#E3B341",
            )
            spacer()
            field("Cel żądanego przekierowania", result.targetComponent)
            spacer()
            status(
                text = result.details,
                tone = if (state == LabConsole.State.SUCCESS) LabConsole.StatusTone.SUCCESS else LabConsole.StatusTone.DANGER,
            )
            section("Odtworzenie ataku przez ADB (PowerShell)")
            command(result.adbPocCommand)
        }
    }
}
