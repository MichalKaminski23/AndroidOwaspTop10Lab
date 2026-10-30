package pl.polsl.owasplab

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

object NetworkClientFactory {
    fun create(): NetworkClient = VulnerableNetworkClient()
}

private class VulnerableNetworkClient : NetworkClient {
    //private val tag = "OWASP_LAB"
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
            val jsonPayload = """{"username": "$user", "password": "$pass"}"""
            val body = jsonPayload.toRequestBody("application/json".toMediaType())

            val request = Request.Builder()
                .url("$baseUrl/api/auth/login")
                .post(body)
                .build()

            client.newCall(request).execute().use { response ->
                response.body?.string() ?: "Błąd: brak odpowiedzi"
            }
        }
}