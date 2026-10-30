package pl.polsl.owasplab

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request

object NetworkClientFactory {
    fun create(): NetworkClient = SecureNetworkClient()
}

private class SecureNetworkClient : NetworkClient {
    private val client = OkHttpClient()
    private val baseUrl = BuildConfig.BASE_URL

    override suspend fun pingBackend(): String = withContext(Dispatchers.IO) {
        val request = Request.Builder()
            .url("$baseUrl/api/health")
            .build()

        client.newCall(request).execute().use { response ->
            response.body?.string() ?: "Brak treści odpowiedzi"
        }
    }

    override suspend fun testLogin(user: String, pass: String): String =
        withContext(Dispatchers.IO) {
            "Wariant secure: implementacja SSL Pinning w przygotowaniu"
        }
}