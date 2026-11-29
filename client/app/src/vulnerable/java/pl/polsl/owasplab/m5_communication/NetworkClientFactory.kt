package pl.polsl.owasplab.m5_communication

import android.content.Context
import android.security.NetworkSecurityPolicy
import okhttp3.OkHttpClient
import pl.polsl.owasplab.BuildConfig

// M5
object NetworkClientFactory {
    fun create(context: Context): NetworkClient = VulnerableNetworkClient(context.applicationContext)
}

private class VulnerableNetworkClient(
    private val context: Context,
) : BaseOkHttpNetworkClient(BuildConfig.BASE_URL) {
    private val client = OkHttpClient.Builder().build()

    override fun activeClient(): OkHttpClient = client

    override suspend fun auditCommunicationSecurity(): CommunicationAuditReport {
        val baseUrl = BuildConfig.BASE_URL
        val isHttps = baseUrl.startsWith("https://", ignoreCase = true)
        val policy = NetworkSecurityPolicy.getInstance()
        val globalCleartext = policy.isCleartextTrafficPermitted
        val localhostCleartext = policy.isCleartextTrafficPermitted("localhost")

        val items = listOf(
            CommunicationAuditItem(
                area = "Protokół transportowy (BASE_URL)",
                finding = baseUrl,
                statusLabel = if (isHttps) "HTTPS" else "PODATNE (CLEARTEXT HTTP)",
                isRisky = !isHttps,
                detail = "Aplikacja łączy się z backendem nieszyfrowanym kanałem HTTP (port 8000). Loginy, hasła, tokeny Bearer i dane konta są czytelne w Wiresharku.",
            ),
            CommunicationAuditItem(
                area = "Polityka Cleartext (NetworkSecurityPolicy)",
                finding = "global=$globalCleartext, localhost=$localhostCleartext",
                statusLabel = if (globalCleartext || localhostCleartext) "PODATNE (CLEARTEXT DOZWOLONY)" else "ZABLOKOWANE",
                isRisky = globalCleartext || localhostCleartext,
                detail = "AndroidManifest ustawia usesCleartextTraffic=\"true\", a network_security_config zezwala na ruch jawny dla wszystkich domen.",
            ),
            CommunicationAuditItem(
                area = "Certificate Pinning i TrustManager",
                finding = "Domyślny OkHttpClient (brak CertificatePinner)",
                statusLabel = "PODATNE (BRAK PINNINGU)",
                isRisky = true,
                detail = "Klient nie weryfikuje skrótu SHA-256 certyfikatu serwera ani nie używa izolowanego magazynu KeyStore.",
            ),
            CommunicationAuditItem(
                area = "Zaufanie do certyfikatów CA użytkownika",
                finding = "<certificates src=\"user\" /> w <base-config> (${context.packageName})",
                statusLabel = "PODATNE (AKCEPTUJE USER CA)",
                isRisky = true,
                detail = "Konfiguracja sieciowa stale ufa certyfikatom zainstalowanym przez użytkownika (np. PortSwigger CA w Burp Suite), umożliwiając aktywne MitM.",
            ),
        )

        return CommunicationAuditReport(
            summary = "Wykryto 4 podatności M5: komunikacja odbywa się jawnym HTTP bez TLS i bez ochrony przed proxy MitM.",
            isSecure = false,
            items = items,
            analysisHint = "Uruchom Wireshark z filtrem 'tcp.port == 8000' lub ustaw proxy 10.0.2.2:8080 w Burp Suite i kliknij '2. Zaloguj (/login)'.",
        )
    }
}
