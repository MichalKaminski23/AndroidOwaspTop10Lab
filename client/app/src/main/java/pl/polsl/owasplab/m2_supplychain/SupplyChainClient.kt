package pl.polsl.owasplab.m2_supplychain

// M2
data class SdkInitResult(
    val success: Boolean,
    val httpCode: Int?,
    val sdkLabel: String,
    val collectedDataSummary: String,
    val serverResponse: String,
    val riskSummary: String,
    val isCompromised: Boolean,
)

// M2
data class RemoteModuleResult(
    val httpCode: Int,
    val isAccepted: Boolean,
    val moduleName: String,
    val downloadUrl: String,
    val sha256: String,
    val signatureVerified: Boolean,
    val rawManifest: String,
    val verificationChecks: List<String>,
    val securityAssessment: String,
)

// M2
data class ApkIntegrityResult(
    val packageName: String,
    val versionName: String,
    val signingSchemeInfo: String,
    val certSha256: String,
    val certSubject: String,
    val installerPackage: String,
    val isDebuggable: Boolean,
    val enforcementEnabled: Boolean,
    val assessment: String,
)

// M2
data class SbomDependencyItem(
    val coordinates: String,
    val source: String,
    val statusLabel: String,
    val isRisky: Boolean,
    val note: String,
)

// M2
data class SupplyChainAuditReport(
    val summary: String,
    val isSecure: Boolean,
    val dependencies: List<SbomDependencyItem>,
    val buildControlsSummary: String,
    val analysisHint: String,
)

// M2
interface SupplyChainClient {
    suspend fun initThirdPartySdk(sdkModule: String): SdkInitResult
    suspend fun fetchRemoteModuleUpdate(sdkModule: String): RemoteModuleResult
    suspend fun verifyApkIntegrity(): ApkIntegrityResult
    suspend fun auditSupplyChain(): SupplyChainAuditReport
}
