package pl.polsl.owasplab

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.InetSocketAddress
import java.net.Proxy

object NetworkClientFactory {
    fun create(context: Context? = null): NetworkClient = VulnerableNetworkClient()
}

private class VulnerableNetworkClient : NetworkClient {
    private val client = OkHttpClient.Builder()
        // .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress("10.0.2.2", 8080)))
        .build()
    private val baseUrl = BuildConfig.BASE_URL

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
}
