package pl.polsl.owasplab.utils

import android.content.Context
import okhttp3.CertificatePinner
import okhttp3.OkHttpClient
import pl.polsl.owasplab.R
import java.security.KeyStore
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

object SecureOkHttpProvider {
    fun createPinnedClient(context: Context): OkHttpClient {
        val appContext = context.applicationContext
        val certificateFactory = CertificateFactory.getInstance("X.509")
        val certificate = appContext.resources.openRawResource(R.raw.server_cert).use { inputStream ->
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
