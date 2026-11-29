package pl.polsl.owasplab.m3_auth

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import pl.polsl.owasplab.databinding.ActivityM3ProtectedVaultBinding
import pl.polsl.owasplab.utils.LabConsole
import pl.polsl.owasplab.utils.setupModuleHeader

// M3
class M3ProtectedVaultActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_FROM_AUTH_UI = "extra_from_auth_ui"
    }

    private lateinit var binding: ActivityM3ProtectedVaultBinding
    private lateinit var console: LabConsole
    private val authClient by lazy { AuthClientFactory.create(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityM3ProtectedVaultBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupModuleHeader(
            header = binding.header,
            title = "M3: Chroniony Panel / Sejf",
            subtitle = "Weryfikacja obejścia ekranu logowania (exported Activity + stan sesji).",
            contentView = binding.contentContainer,
        )

        console = LabConsole(this, binding.consoleCard)
        val launchedExternally = !intent.getBooleanExtra(EXTRA_FROM_AUTH_UI, false)

        console.loading("Weryfikacja uprawnień dostępu do chronionej aktywności...")
        lifecycleScope.launch {
            val result = authClient.inspectVaultAccess(launchedExternally)
            binding.tvVaultSummary.text = if (result.accessGranted) {
                if (result.isBypassed) {
                    "UWAGA: Ekran otwarty bez logowania (Auth Bypass)!"
                } else {
                    "Dostęp przyznany dla konta: ${result.activeUser}"
                }
            } else {
                "Dostęp zablokowany — wymagane ważne uwierzytelnienie w Android Keystore."
            }

            val state = when {
                !result.accessGranted -> LabConsole.State.SUCCESS
                result.isBypassed || result.isManifestExported -> LabConsole.State.WARNING
                else -> LabConsole.State.SUCCESS
            }
            val badge = when {
                !result.accessGranted -> "ODMOWA DOSTĘPU"
                result.isBypassed -> "BYPASS M3!"
                result.isManifestExported -> "OTWARTY (PODATNY)"
                else -> "CHRONIONY (KEYSTORE)"
            }

            console.render(state, badgeText = badge) {
                heading(
                    text = result.authStateLabel,
                    colorHex = if (state == LabConsole.State.SUCCESS) "#56D364" else "#E3B341",
                )
                spacer()
                field("Uruchomienie spoza UI", launchedExternally.toString())
                field("Manifest android:exported", result.isManifestExported.toString())
                field("Konto / Rola", "${result.activeUser} (${result.activeRole})")
                spacer()
                status(
                    text = result.assessment,
                    tone = if (state == LabConsole.State.SUCCESS) LabConsole.StatusTone.SUCCESS else LabConsole.StatusTone.DANGER,
                )
                if (result.secretPayload.isNotBlank()) {
                    section("Dane wewnętrzne chronionego panelu")
                    code(result.secretPayload)
                }
                if (!result.adbBypassCommand.isNullOrBlank()) {
                    section("Test bezpośredniego uruchomienia przez ADB")
                    command(result.adbBypassCommand)
                }
            }
        }
    }
}
