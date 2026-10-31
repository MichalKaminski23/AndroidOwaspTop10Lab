package pl.polsl.owasplab

import android.annotation.SuppressLint
import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.CertificatePinner
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager

object NetworkClientFactory {
    fun create(context: Context): NetworkClient = SecureNetworkClient(context)
}

//private class SecureNetworkClient(context: Context) : NetworkClient {
//    private val baseUrl = BuildConfig.BASE_URL
//    private val client: OkHttpClient = createSecureOkHttpClient(context)
//
//
//    override suspend fun pingBackend(): String = withContext(Dispatchers.IO) {
//        val request = Request.Builder()
//            .url("$baseUrl/api/health")
//            .build()
//
//        client.newCall(request).execute().use { response ->
//            response.body.string()
//        }
//    }
//
//    override suspend fun testLogin(user: String, pass: String): String =
//        withContext(Dispatchers.IO) {
//            val jsonPayload = """{"username": "$user", "password": "$pass"}"""
//            val body = jsonPayload.toRequestBody("application/json".toMediaType())
//
//            val request = Request.Builder()
//                .url("$baseUrl/api/auth/login")
//                .post(body)
//                .build()
//
//            client.newCall(request).execute().use { response ->
//                response.body.string()
//            }
//        }
//
//    @SuppressLint("TrustAllX509TrustManager", "CustomX509TrustManager")
//    private fun createSecureOkHttpClient(context: Context): OkHttpClient {
//        val certificateFactory = CertificateFactory.getInstance("X.509")
//        val certificate = context.resources.openRawResource(R.raw.server_cert).use { inputStream ->
//            certificateFactory.generateCertificate(inputStream) as X509Certificate
//        }
//
//        val x509TrustManager = object : X509TrustManager {
//            override fun checkClientTrusted(
//                chain: Array<out X509Certificate>?,
//                authType: String?
//            ) {
//            }
//
//            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
//                if (chain.isNullOrEmpty()) {
//                    throw CertificateException("Certyfikat serwera jest pusty")
//                }
//                val serverCert = chain[0]
//                serverCert.checkValidity()
//                if (!serverCert.encoded.contentEquals(certificate.encoded)) {
//                    throw CertificateException(
//                        "Wykryto obcy certyfikat (wystawca: ${serverCert.issuerDN.name}). SSL Pinning zablokował połączenie (np. proxy Burp Suite)!"
//                    )
//                }
//            }
//
//            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf(certificate)
//        }
//
//        val sslContext = SSLContext.getInstance("TLS").apply {
//            init(null, arrayOf(x509TrustManager), null)
//        }
//
//        val pin = CertificatePinner.pin(certificate)
//        val certificatePinner = CertificatePinner.Builder()
//            .add("127.0.0.1", pin)
//            .add("localhost", pin)
//            .add("10.0.2.2", pin)
//            .build()
//
//        return OkHttpClient.Builder()
//            .sslSocketFactory(sslContext.socketFactory, x509TrustManager)
//            .certificatePinner(certificatePinner)
//            .build()
//    }
//}

private class SecureNetworkClient(context: Context) : NetworkClient {
    private val baseUrl = BuildConfig.BASE_URL
    private val client: OkHttpClient = createSecureOkHttpClient(context)

    companion object {
        // false -> pełne bezpieczeństwo: SSL Pinning aktywny, Burp zablokowany
        // true  -> tryb laboratoryjny: zezwala na inspekcję HTTPS przez PortSwigger CA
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

    @SuppressLint("TrustAllX509TrustManager", "CustomX509TrustManager")
    private fun createSecureOkHttpClient(context: Context): OkHttpClient {
        val certificateFactory = CertificateFactory.getInstance("X.509")
        val certificate = context.resources.openRawResource(R.raw.server_cert).use { inputStream ->
            certificateFactory.generateCertificate(inputStream) as X509Certificate
        }

        val x509TrustManager = object : X509TrustManager {
            override fun checkClientTrusted(
                chain: Array<out X509Certificate>?,
                authType: String?
            ) {
            }

            override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
                if (chain.isNullOrEmpty()) {
                    throw CertificateException("Certyfikat serwera jest pusty")
                }
                val serverCert = chain[0]
                serverCert.checkValidity()

                val isOriginalCert = serverCert.encoded.contentEquals(certificate.encoded)
                val isBurpCert = serverCert.issuerDN.name.contains("PortSwigger", ignoreCase = true)

                // Jeśli tryb laboratoryjny jest włączony i certyfikat pochodzi z Burpa, zezwalamy:
                if (ALLOW_BURP_LAB_INSPECTION && isBurpCert) {
                    return
                }

                if (!isOriginalCert) {
                    throw CertificateException(
                        "Wykryto obcy certyfikat (wystawca: ${serverCert.issuerDN.name}). SSL Pinning zablokował połączenie (np. proxy Burp Suite)!"
                    )
                }
            }

            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf(certificate)
        }

        val sslContext = SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(x509TrustManager), null)
        }

        val builder = OkHttpClient.Builder()
            .sslSocketFactory(sslContext.socketFactory, x509TrustManager)

        // W trybie bezpiecznym włączamy CertificatePinner; w trybie labu z Burpem go pomijamy:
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

// pamiętać że dużo zmian, w tym proxy w wifi czy certyfikat, dla https nie da się podejrzeć ruchu normalnie, android blokujue te obce certyfikati i dlatego taki kod