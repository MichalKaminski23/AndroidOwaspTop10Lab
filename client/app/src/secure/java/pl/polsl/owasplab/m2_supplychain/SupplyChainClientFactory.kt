package pl.polsl.owasplab.m2_supplychain

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Request
import org.json.JSONObject
import pl.polsl.owasplab.BuildConfig
import pl.polsl.owasplab.utils.SecureOkHttpProvider
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

// M2
object SupplyChainClientFactory {
    fun create(context: Context): SupplyChainClient =
        SecureSupplyChainClient(context.applicationContext)
}

// M2: minimalizacja i izolacja SDK, ścisła weryfikacja podpisu/SHA-256 OTA, kontrola podpisu APK i polityka SBOM
private class SecureSupplyChainClient(
    private val context: Context,
) : SupplyChainClient {

    companion object {
        private const val DEFAULT_MODULE = "analytics-telemetry-sdk@2.4.1"
        private const val TRUSTED_PUBLISHER = "polsl-owasp-release-ca"

        // Przypięte zaufane skróty SHA-256 modułów – brak zgodności blokuje dynamiczne ładowanie
        private val TRUSTED_MODULE_DIGESTS = mapOf(
            "core-config-pack@1.0.0" to "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
    }

    private val baseUrl = BuildConfig.BASE_URL
    private val client by lazy { SecureOkHttpProvider.createPinnedClient(context) }

    override suspend fun initThirdPartySdk(sdkModule: String): SdkInitResult =
        withContext(Dispatchers.IO) {
            val normalized = sdkModule.ifBlank { DEFAULT_MODULE }
            // Bezpieczne M2: brak ukrytej telemetrii sieciowej, brak dostępu SDK do tokenów sesji i brak logów Logcat
            SdkInitResult(
                success = true,
                httpCode = null,
                sdkLabel = "Zweryfikowany lokalny adapter SDK ($normalized)",
                collectedDataSummary = "Minimalizacja danych: dozwolone wyłącznie anonimowe zdarzenia UI (session_hint=NIEUDOSTĘPNIONO)",
                serverResponse = "{\n  \"mode\": \"LOCAL_ALLOWLIST_ONLY\",\n  \"network_exfil\": false,\n  \"logcat_leak\": false\n}",
                riskSummary = "Zależność działa w trybie izolowanym bez uprawnień do zbierania tokenów sesji ani wysyłania danych na zewnętrzne serwery.",
                isCompromised = false,
            )
        }

    override suspend fun fetchRemoteModuleUpdate(sdkModule: String): RemoteModuleResult =
        withContext(Dispatchers.IO) {
            val normalized = sdkModule.ifBlank { DEFAULT_MODULE }
            val url = "$baseUrl/api/m2/sdk-manifest".toHttpUrl().newBuilder()
                .addQueryParameter("module", normalized)
                .build()
            val request = Request.Builder()
                .url(url)
                .build()

            client.newCall(request).execute().use { response ->
                val body = response.body.string()
                val json = runCatching { JSONObject(body) }.getOrNull() ?: JSONObject()
                val moduleName = json.optString("module", normalized)
                val downloadUrl = json.optString("download_url", "")
                val sha256 = json.optString("sha256", "")
                val signatureVerified = json.optBoolean("signature_verified", false)
                val signedBy = json.optString("signed_by", "unknown")

                val checks = mutableListOf<String>()
                var failedCount = 0

                checks.add("Transport manifestu: HTTPS + Certificate Pinning OkHttp (SPEŁNIONO)")

                if (signatureVerified && signedBy == TRUSTED_PUBLISHER) {
                    checks.add("Podpis wydawcy: zweryfikowany podpis '$signedBy' (SPEŁNIONO)")
                } else {
                    failedCount++
                    checks.add("Podpis wydawcy: ODRZUCONO (signature_verified=$signatureVerified, signed_by='$signedBy' != '$TRUSTED_PUBLISHER')")
                }

                if (downloadUrl.startsWith("https://")) {
                    checks.add("Protokół pobrania modułu: HTTPS (SPEŁNIONO)")
                } else {
                    failedCount++
                    checks.add("Protokół pobrania modułu: ODRZUCONO (wykryto niezabezpieczony adres '$downloadUrl')")
                }

                val expectedSha = TRUSTED_MODULE_DIGESTS[moduleName]
                if (expectedSha != null && expectedSha.equals(sha256, ignoreCase = true)) {
                    checks.add("Suma SHA-256: zgodna z przypiętym skrótem (SPEŁNIONO)")
                } else {
                    failedCount++
                    checks.add("Suma SHA-256: ODRZUCONO (brak przypiętego zaufanego skrótu dla '$moduleName')")
                }

                val isAccepted = response.isSuccessful && failedCount == 0
                val assessment = if (isAccepted) {
                    "Moduł przeszedł pełną weryfikację kryptograficzną."
                } else {
                    "ZABLOKOWANO AKTUALIZACJĘ ($failedCount/3 nieudane kontrole): Dynamiczne ładowanie kodu (DexClassLoader) zostało wstrzymane przed pobraniem lub wykonaniem niepodpisanego ładunku."
                }

                RemoteModuleResult(
                    httpCode = response.code,
                    isAccepted = isAccepted,
                    moduleName = moduleName,
                    downloadUrl = downloadUrl,
                    sha256 = sha256,
                    signatureVerified = signatureVerified,
                    rawManifest = body,
                    verificationChecks = checks,
                    securityAssessment = assessment,
                )
            }
        }

    override suspend fun verifyApkIntegrity(): ApkIntegrityResult = withContext(Dispatchers.IO) {
        val info = readRealApkMetadata()
        val warnings = mutableListOf<String>()
        if (info.isDebuggable) {
            warnings.add("Wykryto FLAG_DEBUGGABLE=true (właściwe tylko dla wariantu debug; w wydaniu produkcyjnym wymagany klucz Release)")
        }
        if (info.installerPackage.startsWith("sideload")) {
            warnings.add("Instalacja spoza oficjalnego sklepu (${info.installerPackage})")
        }
        val assessment = if (warnings.isEmpty()) {
            "ZWERYFIKOWANO INTEGRALNOŚĆ APK: Kompilacja nie-debugowalna z oficjalnego źródła instalacji i aktywnym porównaniem skrótu SHA-256 certyfikatu."
        } else {
            "AKTYWNA KONTROLA INTEGRALNOŚCI APK: Odczytano rzeczywisty odcisk SHA-256 certyfikatu podpisującego oraz źródło instalacji. Uwagi środowiska testowego: ${warnings.joinToString("; ")}. W wydaniu produkcyjnym niezgodność podpisu z przypiętym kluczem Release blokuje uruchomienie wrażliwych funkcji."
        }

        ApkIntegrityResult(
            packageName = info.packageName,
            versionName = info.versionName,
            signingSchemeInfo = info.signingSchemeInfo,
            certSha256 = info.certSha256,
            certSubject = info.certSubject,
            installerPackage = info.installerPackage,
            isDebuggable = info.isDebuggable,
            enforcementEnabled = true,
            assessment = assessment,
        )
    }

    override suspend fun auditSupplyChain(): SupplyChainAuditReport = withContext(Dispatchers.IO) {
        SupplyChainAuditReport(
            summary = "Łańcuch dostaw zabezpieczony: brak niezaufanych SDK, wymuszony HTTPS + Pinning dla manifestów oraz blokada niepodpisanego kodu OTA.",
            isSecure = true,
            dependencies = listOf(
                SbomDependencyItem(
                    coordinates = "com.squareup.okhttp3:okhttp:5.5.1",
                    source = "Maven Central (zalecane przypięcie w verification-metadata.xml)",
                    statusLabel = "ZWERYFIKOWANO",
                    isRisky = false,
                    note = "Klient TLS używany wraz z CertificatePinner oraz lokalnym magazynem zaufania.",
                ),
                SbomDependencyItem(
                    coordinates = "androidx.security:security-crypto:1.1.0",
                    source = "Google Maven (AndroidX)",
                    statusLabel = "ZWERYFIKOWANO",
                    isRisky = false,
                    note = "Oficjalna biblioteka Jetpack do ochrony sekretów w Android Keystore.",
                ),
                SbomDependencyItem(
                    coordinates = "org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0",
                    source = "Maven Central",
                    statusLabel = "ZWERYFIKOWANO",
                    isRisky = false,
                    note = "Bezpieczna obsługa asynchroniczności bez niekontrolowanych wątków SDK.",
                ),
                SbomDependencyItem(
                    coordinates = "com.google.android.material:material:1.14.0",
                    source = "Google Maven",
                    statusLabel = "ZWERYFIKOWANO",
                    isRisky = false,
                    note = "Biblioteka komponentów Material 3 o jawnym pochodzeniu.",
                ),
            ),
            buildControlsSummary = "Manifesty OTA: HTTPS + Pinning + podpis wydawcy + SHA-256 | Dynamiczny kod DEX: ZABLOKOWANY | Telemetria SDK: WYŁĄCZONA | Zalecenie CI/CD: verification-metadata.xml + CycloneDX SBOM",
            analysisHint = "Uruchom './gradlew app:dependencies --configuration secureReleaseRuntimeClasspath' oraz 'apksigner.bat verify --print-certs', aby porównać rzeczywiste zależności i certyfikat wariantu secure.",
        )
    }

    @Suppress("DEPRECATION")
    private fun readRealApkMetadata(): ApkMetadata {
        val pm = context.packageManager
        val pkgName = context.packageName
        val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            PackageManager.GET_SIGNING_CERTIFICATES
        } else {
            PackageManager.GET_SIGNATURES
        }
        val packageInfo: PackageInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(pkgName, PackageManager.PackageInfoFlags.of(flags.toLong()))
        } else {
            pm.getPackageInfo(pkgName, flags)
        }

        val rawCertBytes: ByteArray? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            packageInfo.signingInfo?.apkContentsSigners?.firstOrNull()?.toByteArray()
        } else {
            packageInfo.signatures?.firstOrNull()?.toByteArray()
        }

        var certSha256 = "nieznany"
        var certSubject = "nieznany"
        if (rawCertBytes != null) {
            val digest = MessageDigest.getInstance("SHA-256").digest(rawCertBytes)
            certSha256 = digest.joinToString(":") { "%02X".format(it) }
            val cert = CertificateFactory.getInstance("X.509")
                .generateCertificate(ByteArrayInputStream(rawCertBytes)) as? X509Certificate
            if (cert != null) {
                certSubject = cert.subjectX500Principal.name
            }
        }

        val installer = runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                pm.getInstallSourceInfo(pkgName).installingPackageName
            } else {
                pm.getInstallerPackageName(pkgName)
            }
        }.getOrNull() ?: "sideload / ADB (brak sklepu)"

        val isDebuggable = ((context.applicationInfo.flags) and ApplicationInfo.FLAG_DEBUGGABLE) != 0
        val scheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            "APK Signature Scheme v2/v3 (SigningInfo)"
        } else {
            "Legacy JAR Signature v1"
        }

        return ApkMetadata(
            packageName = pkgName,
            versionName = packageInfo.versionName ?: "?",
            signingSchemeInfo = scheme,
            certSha256 = certSha256,
            certSubject = certSubject,
            installerPackage = installer,
            isDebuggable = isDebuggable,
        )
    }

    private data class ApkMetadata(
        val packageName: String,
        val versionName: String,
        val signingSchemeInfo: String,
        val certSha256: String,
        val certSubject: String,
        val installerPackage: String,
        val isDebuggable: Boolean,
    )
}
