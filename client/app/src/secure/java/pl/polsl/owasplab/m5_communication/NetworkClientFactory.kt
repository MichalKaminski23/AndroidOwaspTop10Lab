package pl.polsl.owasplab.m5_communication

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.CertificatePinner
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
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
    fun create(context: Context): NetworkClient = SecureNetworkClient(context)
}

private class SecureNetworkClient(context: Context) : NetworkClient {
    private val baseUrl = BuildConfig.BASE_URL
    private val client: OkHttpClient = createSecureOkHttpClient(context)

    companion object {
        private const val ALLOW_BURP_LAB_INSPECTION = true
    }

    override suspend fun pingBackend(): String = withContext(Dispatchers.IO) {
        val request = Request.Builder()
            .url("$baseUrl/api/health")
            .build()

        client.newCall(request).execute().use { response ->
            response.body.string()
        }
    }

    override suspend fun testLogin(user: String, pass: String): String =
        withContext(Dispatchers.IO) {
            val jsonPayload = """{"username": "$user", "password": "$pass"}"""
            val body = jsonPayload.toRequestBody("application/json".toMediaType())

            val request = Request.Builder()
                .url("$baseUrl/api/auth/login")
                .post(body)
                .build()

            client.newCall(request).execute().use { response ->
                response.body.string()
            }
        }

    private fun createSecureOkHttpClient(context: Context): OkHttpClient {
        val certificateFactory = CertificateFactory.getInstance("X.509")
        val certificate = context.resources.openRawResource(R.raw.server_cert).use { inputStream ->
            certificateFactory.generateCertificate(inputStream) as X509Certificate
        }

        val trustManagerFactory = TrustManagerFactory.getInstance(
            TrustManagerFactory.getDefaultAlgorithm()
        ).apply {
            if (ALLOW_BURP_LAB_INSPECTION) {
                init(null as KeyStore?)
            } else {
                val keyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                    load(null, null)
                    setCertificateEntry("owasp-mobile-lab-server", certificate)
                }
                init(keyStore)
            }
        }

        val trustManager = trustManagerFactory.trustManagers
            .filterIsInstance<X509TrustManager>()
            .first()

        val sslContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(trustManager), null)
        }

        val builder = OkHttpClient.Builder()
            .sslSocketFactory(sslContext.socketFactory, trustManager)

        if (!ALLOW_BURP_LAB_INSPECTION) {
            val pin = CertificatePinner.pin(certificate)
            val certificatePinner = CertificatePinner.Builder()
                .add("127.0.0.1", pin)
                .add("localhost", pin)
                .add("10.0.2.2", pin)
                .build()
            builder.certificatePinner(certificatePinner)
        } else {
            builder.hostnameVerifier { hostname, _ ->
                hostname == "127.0.0.1" || hostname == "localhost" || hostname == "10.0.2.2"
            }
        }

        return builder.build()
    }
}
