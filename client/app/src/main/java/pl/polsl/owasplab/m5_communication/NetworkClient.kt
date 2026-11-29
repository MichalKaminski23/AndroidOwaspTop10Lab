package pl.polsl.owasplab.m5_communication

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject

// M5
data class HttpResponseResult(
    val code: Int,
    val isSuccessful: Boolean,
    val body: String,
)

// M5
data class CommunicationAuditItem(
    val area: String,
    val finding: String,
    val statusLabel: String,
    val isRisky: Boolean,
    val detail: String,
)

// M5
data class CommunicationAuditReport(
    val summary: String,
    val isSecure: Boolean,
    val items: List<CommunicationAuditItem>,
    val analysisHint: String,
)

// M5
interface NetworkClient {
    val supportsPinningControl: Boolean get() = false
    var isPinningEnabled: Boolean
        get() = false
        set(_) {}

    suspend fun pingBackend(): HttpResponseResult
    suspend fun testLogin(user: String, pass: String): HttpResponseResult
    suspend fun fetchAccount(token: String): HttpResponseResult
    suspend fun auditCommunicationSecurity(): CommunicationAuditReport
}

// M5
abstract class BaseOkHttpNetworkClient(
    private val baseUrl: String,
) : NetworkClient {

    protected abstract fun activeClient(): OkHttpClient

    override suspend fun pingBackend(): HttpResponseResult = executeRequest(
        Request.Builder()
            .url("$baseUrl/api/health")
            .build()
    )

    override suspend fun testLogin(user: String, pass: String): HttpResponseResult {
        val jsonPayload = JSONObject().apply {
            put("username", user)
            put("password", pass)
        }.toString()
        val body = jsonPayload.toRequestBody("application/json".toMediaType())

        val request = Request.Builder()
            .url("$baseUrl/api/m5/auth/login")
            .post(body)
            .build()

        return executeRequest(request)
    }

    override suspend fun fetchAccount(token: String): HttpResponseResult {
        val requestBuilder = Request.Builder()
            .url("$baseUrl/api/m5/user/account")

        if (token.isNotBlank()) {
            requestBuilder.addHeader("Authorization", "Bearer $token")
        }

        return executeRequest(requestBuilder.build())
    }

    private suspend fun executeRequest(request: Request): HttpResponseResult =
        withContext(Dispatchers.IO) {
            activeClient().newCall(request).execute().use { response ->
                HttpResponseResult(
                    code = response.code,
                    isSuccessful = response.isSuccessful,
                    body = response.body.string(),
                )
            }
        }
}
