package pl.polsl.owasplab.m1_credentials

// M1
data class CredentialAuthResult(
    val success: Boolean,
    val httpCode: Int?,
    val methodLabel: String,
    val tokenPreview: String,
    val message: String,
    val isBackdoor: Boolean = false,
)

// M1
data class ServiceCallResult(
    val code: Int,
    val isSuccessful: Boolean,
    val body: String,
    val usedCredentialLabel: String,
    val replayCurlCommand: String? = null,
)

// M1
data class CredentialAuditItem(
    val source: String,
    val keyName: String,
    val valuePreview: String,
    val riskNote: String,
)

// M1
data class CredentialAuditReport(
    val summary: String,
    val isSecure: Boolean,
    val items: List<CredentialAuditItem>,
    val analysisHint: String,
)

// M1
interface CredentialClient {
    suspend fun authenticate(username: String, password: String): CredentialAuthResult
    suspend fun callServiceApi(): ServiceCallResult
    suspend fun auditCredentials(): CredentialAuditReport
    suspend fun clearSession(): String
}
