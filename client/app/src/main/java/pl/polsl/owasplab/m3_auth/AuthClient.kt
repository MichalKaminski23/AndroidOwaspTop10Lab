package pl.polsl.owasplab.m3_auth

// M3
data class AuthLoginResult(
    val success: Boolean,
    val httpCode: Int?,
    val methodLabel: String,
    val username: String,
    val role: String,
    val tokenPreview: String,
    val localPinCheckSummary: String,
    val message: String,
    val isWeakFlow: Boolean = false,
)

// M3
data class DocumentAccessResult(
    val httpCode: Int,
    val isSuccessful: Boolean,
    val docId: Int,
    val usedAccount: String,
    val body: String,
    val assessment: String,
    val replayCurlCommand: String? = null,
)

// M3
data class AdminActionResult(
    val httpCode: Int,
    val isSuccessful: Boolean,
    val usedAccount: String,
    val sentRoleHeader: String?,
    val body: String,
    val assessment: String,
    val replayCurlCommand: String? = null,
)

// M3
data class VaultAccessResult(
    val accessGranted: Boolean,
    val isBypassed: Boolean,
    val isManifestExported: Boolean,
    val authStateLabel: String,
    val activeUser: String,
    val activeRole: String,
    val secretPayload: String,
    val assessment: String,
    val adbBypassCommand: String? = null,
)

// M3
data class AuthAuditItem(
    val area: String,
    val finding: String,
    val statusLabel: String,
    val isRisky: Boolean,
    val detail: String,
)

// M3
data class AuthAuditReport(
    val summary: String,
    val isSecure: Boolean,
    val items: List<AuthAuditItem>,
    val analysisHint: String,
)

// M3
interface AuthClient {
    suspend fun loginWithPin(username: String, password: String, pin: String): AuthLoginResult
    suspend fun accessDocument(docId: Int): DocumentAccessResult
    suspend fun executeAdminAction(action: String): AdminActionResult
    suspend fun canOpenVaultFromUi(): VaultAccessResult
    suspend fun inspectVaultAccess(launchedExternally: Boolean): VaultAccessResult
    suspend fun auditAuthSecurity(): AuthAuditReport
}
