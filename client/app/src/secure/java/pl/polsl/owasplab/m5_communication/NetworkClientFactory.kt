package pl.polsl.owasplab.m5_communication

import android.content.Context
import okhttp3.CertificatePinner
import okhttp3.OkHttpClient
import pl.polsl.owasplab.BuildConfig
import pl.polsl.owasplab.R
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

// M5
object NetworkClientFactory {
    fun create(context: Context): NetworkClient = SecureNetworkClient(context.applicationContext)
}

private class SecureNetworkClient(
    private val context: Context,
) : BaseOkHttpNetworkClient(BuildConfig.BASE_URL) {

    override val supportsPinningControl: Boolean = BuildConfig.DEBUG
    override var isPinningEnabled: Boolean = true

    private val pinnedClient: OkHttpClient by lazy { createPinnedOkHttpClient(context) }
    private val burpInspectionClient: OkHttpClient by lazy { OkHttpClient.Builder().build() }

    override fun activeClient(): OkHttpClient =
        if (isPinningEnabled) pinnedClient else burpInspectionClient

    private fun createPinnedOkHttpClient(context: Context): OkHttpClient {
        val certificateFactory = CertificateFactory.getInstance("X.509")
        val certificate = context.resources.openRawResource(R.raw.server_cert).use { inputStream ->
            certificateFactory.generateCertificate(inputStream) as X509Certificate
        }

        val keyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("owasp-mobile-lab-server", certificate)
        }

        val trustManagerFactory = TrustManagerFactory.getInstance(
            TrustManagerFactory.getDefaultAlgorithm()
        ).apply {
            init(keyStore)
        }

        val trustManager = trustManagerFactory.trustManagers
            .filterIsInstance<X509TrustManager>()
            .first()

        val sslContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(trustManager), null)
        }

        val pin = CertificatePinner.pin(certificate)
        val certificatePinner = CertificatePinner.Builder()
            .add("127.0.0.1", pin)
            .add("localhost", pin)
            .add("10.0.2.2", pin)
            .build()

        return OkHttpClient.Builder()
            .sslSocketFactory(sslContext.socketFactory, trustManager)
            .certificatePinner(certificatePinner)
            .build()
    }
}
