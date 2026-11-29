package pl.polsl.owasplab.m2_supplychain

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.launch
import pl.polsl.owasplab.databinding.ActivityM2SupplyChainBinding
import pl.polsl.owasplab.utils.LabConsole
import pl.polsl.owasplab.utils.hideKeyboard
import pl.polsl.owasplab.utils.setupModuleHeader

// M2
class M2SupplyChainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityM2SupplyChainBinding
    private lateinit var console: LabConsole
    private val supplyChainClient by lazy { SupplyChainClientFactory.create(this) }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityM2SupplyChainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupModuleHeader(
            header = binding.header,
            title = "M2: Inadequate Supply Chain Security",
            subtitle = "Skompromitowane SDK, niepodpisane aktualizacje OTA, integralność APK i SBOM.",
            contentView = binding.contentContainer,
        )

        console = LabConsole(this, binding.consoleCard)

        binding.btnInitSdk.setOnClickListener {
            hideKeyboard()
            val sdkModule = binding.etSdkModule.text.toString().trim()
            console.loading("Inicjalizacja zewnętrznego SDK '$sdkModule'...")
            lifecycleScope.launch {
                try {
                    val result = supplyChainClient.initThirdPartySdk(sdkModule)
                    val state = if (result.isCompromised) LabConsole.State.WARNING else LabConsole.State.SUCCESS
                    val badge = if (result.isCompromised) {
                        result.httpCode?.let { "EXFIL HTTP $it" } ?: "RYZYKO SDK"
                    } else {
                        "IZOLOWANE SDK"
                    }
                    console.render(state, badgeText = badge) {
                        heading(
                            text = result.sdkLabel,
                            colorHex = if (result.isCompromised) "#E3B341" else "#56D364",
                        )
                        spacer()
                        field("Zebrane dane", result.collectedDataSummary)
                        note(result.riskSummary)
                        section("Odpowiedź / stan modułu SDK")
                        code(result.serverResponse)
                    }
                } catch (e: Exception) {
                    console.error(
                        title = "Błąd inicjalizacji SDK (${e.javaClass.simpleName})",
                        details = e.message,
                        badgeText = "BŁĄD NET/TLS",
                    )
                }
            }
        }

        binding.btnFetchUpdate.setOnClickListener {
            hideKeyboard()
            val sdkModule = binding.etSdkModule.text.toString().trim()
            console.loading("Pobieranie manifestu zdalnego modułu '$sdkModule'...")
            lifecycleScope.launch {
                try {
                    val result = supplyChainClient.fetchRemoteModuleUpdate(sdkModule)
                    val state = if (result.isAccepted) LabConsole.State.WARNING else LabConsole.State.SUCCESS
                    val badge = if (result.isAccepted) "ZAAKCEPTOWANO!" else "ZABLOKOWANO"
                    console.render(state, badgeText = badge) {
                        heading(
                            text = if (result.isAccepted) {
                                "Zaakceptowano niezweryfikowany moduł OTA"
                            } else {
                                "Odrzucono niezaufany moduł OTA"
                            },
                            colorHex = if (result.isAccepted) "#E3B341" else "#56D364",
                        )
                        spacer()
                        field("Moduł", result.moduleName)
                        field("Adres pobrania", result.downloadUrl)
                        field("Podpis kryptograficzny", result.signatureVerified.toString())
                        field("SHA-256", result.sha256)
                        section("Kontrole łańcucha dostaw")
                        result.verificationChecks.forEach { check ->
                            bullet(
                                label = if (result.isAccepted) "Pominięto" else "Kontrola",
                                value = check,
                                valueColorHex = if (result.isAccepted) "#FF7B72" else "#7EE787",
                            )
                        }
                        spacer()
                        status(
                            text = result.securityAssessment,
                            tone = if (result.isAccepted) LabConsole.StatusTone.DANGER else LabConsole.StatusTone.SUCCESS,
                        )
                        section("Manifest zwrócony przez serwer (HTTP ${result.httpCode})")
                        code(result.rawManifest)
                    }
                } catch (e: Exception) {
                    console.error(
                        title = "Błąd pobierania manifestu (${e.javaClass.simpleName})",
                        details = e.message,
                        badgeText = "BŁĄD NET/TLS",
                    )
                }
            }
        }

        binding.btnVerifyApk.setOnClickListener {
            hideKeyboard()
            console.loading("Weryfikacja podpisu i integralności zainstalowanego APK...")
            lifecycleScope.launch {
                try {
                    val result = supplyChainClient.verifyApkIntegrity()
                    val state = if (result.enforcementEnabled) LabConsole.State.INFO else LabConsole.State.WARNING
                    val badge = if (result.enforcementEnabled) "KONTROLA AKTYWNA" else "BRAK KONTROLI"
                    console.render(state, badgeText = badge) {
                        title("INTEGRALNOŚĆ I PODPIS CYFROWY APK")
                        spacer()
                        field("Pakiet", "${result.packageName} (v${result.versionName})")
                        field("Schemat podpisu", result.signingSchemeInfo)
                        field("Podmiot certyfikatu", result.certSubject)
                        field(
                            label = "Odcisk SHA-256",
                            value = result.certSha256,
                            valueColorHex = "#79C0FF",
                        )
                        field("Źródło instalacji", result.installerPackage)
                        field(
                            label = "FLAG_DEBUGGABLE",
                            value = result.isDebuggable.toString(),
                            valueColorHex = if (result.isDebuggable) "#E3B341" else "#7EE787",
                        )
                        section("Ocena odporności na przepakowanie (APK Repackaging)")
                        status(
                            text = result.assessment,
                            tone = if (result.enforcementEnabled) LabConsole.StatusTone.INFO else LabConsole.StatusTone.DANGER,
                        )
                    }
                } catch (e: Exception) {
                    console.error("Błąd odczytu podpisu APK", e.message, badgeText = "BŁĄD")
                }
            }
        }

        binding.btnAuditSbom.setOnClickListener {
            hideKeyboard()
            console.loading("Analiza zależności (SBOM) i kontroli procesu budowania...")
            lifecycleScope.launch {
                try {
                    val report = supplyChainClient.auditSupplyChain()
                    console.render(LabConsole.State.DUMP, badgeText = "AUDYT SBOM") {
                        title("AUDYT ŁAŃCUCHA DOSTAW (SBOM / GRADLE)")
                        spacer()
                        status(
                            text = report.summary,
                            tone = if (report.isSecure) LabConsole.StatusTone.SUCCESS else LabConsole.StatusTone.DANGER,
                        )

                        report.dependencies.forEachIndexed { index, dep ->
                            section("${index + 1}. ${dep.coordinates}")
                            field("Pochodzenie", dep.source)
                            field(
                                label = "Status",
                                value = dep.statusLabel,
                                valueColorHex = if (dep.isRisky) "#FF7B72" else "#7EE787",
                            )
                            note(dep.note)
                        }

                        section("Kontrole procesu budowania (Gradle / CI)")
                        note(report.buildControlsSummary)
                        section("Wskazówka badawcza (apksigner / Gradle)")
                        note(report.analysisHint)
                    }
                } catch (e: Exception) {
                    console.error("Błąd audytu SBOM", e.message, badgeText = "BŁĄD")
                }
            }
        }
    }
}
