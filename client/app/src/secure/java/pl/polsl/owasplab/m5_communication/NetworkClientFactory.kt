package pl.polsl.owasplab.m5_communication

import android.content.Context
import android.security.NetworkSecurityPolicy
import okhttp3.CertificatePinner
import okhttp3.OkHttpClient
import pl.polsl.owasplab.BuildConfig
import pl.polsl.owasplab.R
import pl.polsl.owasplab.utils.SecureOkHttpProvider
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

// M5
object NetworkClientFactory {
    fun create(context: Context): NetworkClient = SecureNetworkClient(context.applicationContext)
}

private class SecureNetworkClient(
    private val context: Context,
) : BaseOkHttpNetworkClient(BuildConfig.BASE_URL) {

    override val supportsPinningControl: Boolean = BuildConfig.DEBUG
    override var isPinningEnabled: Boolean = true

    private val pinnedClient: OkHttpClient by lazy {
        SecureOkHttpProvider.createPinnedClient(context)
    }
    private val burpInspectionClient: OkHttpClient by lazy { OkHttpClient.Builder().build() }

    override fun activeClient(): OkHttpClient =
        if (isPinningEnabled) pinnedClient else burpInspectionClient

    override suspend fun auditCommunicationSecurity(): CommunicationAuditReport {
        val baseUrl = BuildConfig.BASE_URL
        val isHttps = baseUrl.startsWith("https://", ignoreCase = true)
        val policy = NetworkSecurityPolicy.getInstance()
        val globalCleartext = policy.isCleartextTrafficPermitted
        val localhostCleartext = policy.isCleartextTrafficPermitted("localhost")
        val cleartextBlocked = !globalCleartext && !localhostCleartext

        val serverPin = runCatching {
            val certFactory = CertificateFactory.getInstance("X.509")
            val cert = context.resources.openRawResource(R.raw.server_cert).use {
                certFactory.generateCertificate(it) as X509Certificate
            }
            CertificatePinner.pin(cert)
        }.getOrDefault("sha256/<błąd odczytu @raw/server_cert>")

        val pinningActive = isPinningEnabled
        val allSecure = isHttps && cleartextBlocked && pinningActive

        val items = listOf(
            CommunicationAuditItem(
                area = "Protokół transportowy (BASE_URL)",
                finding = baseUrl,
                statusLabel = if (isHttps) "BEZPIECZNE (TLS / HTTPS)" else "PODATNE (HTTP)",
                isRisky = !isHttps,
                detail = "Komunikacja z backendem wymusza szyfrowany kanał HTTPS (TLS na porcie 8443).",
            ),
            CommunicationAuditItem(
                area = "Polityka Cleartext (NetworkSecurityPolicy)",
                finding = "global=$globalCleartext, localhost=$localhostCleartext",
                statusLabel = if (cleartextBlocked) "BEZPIECZNE (CLEARTEXT ZABLOKOWANY)" else "CLEARTEXT DOZWOLONY",
                isRisky = !cleartextBlocked,
                detail = "Flaga usesCleartextTraffic=\"false\" oraz <base-config cleartextTrafficPermitted=\"false\" /> blokują przypadkowy ruch HTTP.",
            ),
            CommunicationAuditItem(
                area = "Certificate Pinning (SecureOkHttpProvider)",
                finding = if (pinningActive) "Aktywny pin: $serverPin" else "WYŁĄCZONY przełącznikiem DEBUG (burpInspectionClient)",
                statusLabel = if (pinningActive) "BEZPIECZNE (PINNING AKTYWNY)" else "TRYB BADAWCZY (PINNING OFF)",
                isRisky = !pinningActive,
                detail = if (pinningActive) {
                    "Własny KeyStore (@raw/server_cert) + CertificatePinner blokuje obce certyfikaty proxy MitM (np. Burp Suite)."
                } else {
                    "Wyłączyłeś pinning w menu debugowym — połączenia używają domyślnego klienta, aby umożliwić inspekcję HTTPS w Burp Suite."
                },
            ),
            CommunicationAuditItem(
                area = "Zaufanie do User CA (<debug-overrides>)",
                finding = "BuildConfig.DEBUG=${BuildConfig.DEBUG} (${context.packageName})",
                statusLabel = "BEZPIECZNE (IZOLACJA DEBUG-OVERRIDES)",
                isRisky = false,
                detail = "Certyfikaty użytkownika (<certificates src=\"user\" />) są umieszczone wyłącznie w <debug-overrides> — system Android ignoruje je w buildach release.",
            ),
        )

        val summary = if (allSecure) {
            "Konfiguracja M5 bezpieczna: ruch wymusza HTTPS/TLS, Cleartext jest zablokowany, a Certificate Pinning aktywny."
        } else {
            "Tryb badawczy M5 (DEBUG): Certificate Pinning został ręcznie wyłączony przełącznikiem — ruch HTTPS można podejrzeć w Burp Suite."
        }

        return CommunicationAuditReport(
            summary = summary,
            isSecure = allSecure,
            items = items,
            analysisHint = "Sprawdź filtr 'tcp.port == 8443' w Wiresharku (wyłącznie Encrypted Application Data) lub przetestuj przełącznik pinningu z proxy Burp Suite 10.0.2.2:8080.",
        )
    }
}
