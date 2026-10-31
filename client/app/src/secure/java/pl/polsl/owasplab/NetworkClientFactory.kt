package pl.polsl.owasplab

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.CertificatePinner
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

object NetworkClientFactory {
    fun create(context: Context): NetworkClient = SecureNetworkClient(context)
}

private class SecureNetworkClient(context: Context) : NetworkClient {
    private val baseUrl = BuildConfig.BASE_URL
    private val client: OkHttpClient = createSecureOkHttpClient(context)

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
        val certificate = context.resources.openRawResource(R.raw.cert).use { inputStream ->
            certificateFactory.generateCertificate(inputStream) as X509Certificate
        }

        val keyStore = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("owasp_lab_server", certificate)
        }

        val trustManagerFactory = TrustManagerFactory.getInstance(
            TrustManagerFactory.getDefaultAlgorithm()
        ).apply {
            init(keyStore)
        }

        val x509TrustManager = trustManagerFactory.trustManagers
            .filterIsInstance<X509TrustManager>()
            .first()

        val sslContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(x509TrustManager), null)
        }

        val pin = CertificatePinner.pin(certificate)
        val certificatePinner = CertificatePinner.Builder()
            .add("127.0.0.1", pin)
            .add("localhost", pin)
            //.add("10.0.2.2", pin)
            .build()

        return OkHttpClient.Builder()
            .sslSocketFactory(sslContext.socketFactory, x509TrustManager)
            .certificatePinner(certificatePinner)
//            .proxy(
//                java.net.Proxy(
//                    java.net.Proxy.Type.HTTP,
//                    java.net.InetSocketAddress("10.0.2.2", 8080)
//                )
//            )
            .build()
    }
}
