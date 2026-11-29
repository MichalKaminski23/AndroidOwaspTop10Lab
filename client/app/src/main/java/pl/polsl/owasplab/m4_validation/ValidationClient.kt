package pl.polsl.owasplab.m4_validation

import android.content.Intent

// M4
data class SqlNoteRecord(
    val id: Int,
    val owner: String,
    val title: String,
    val content: String,
    val isPrivate: Boolean,
    val secretFlag: String?,
)

// M4
data class SqlQueryResult(
    val isVulnerableQuery: Boolean,
    val executedQuery: String,
    val inputRejected: Boolean,
    val records: List<SqlNoteRecord>,
    val assessment: String,
    val sqlInjectionHint: String? = null,
)

// M4
data class WebViewConfig(
    val javaScriptEnabled: Boolean,
    val allowFileAccess: Boolean,
    val exposeJsBridge: Boolean,
    val htmlEncodedInput: Boolean,
    val renderedHtml: String,
    val securityAssessment: String,
    val bridgeSecret: String? = null,
)

// M4
data class IntentRedirectAttemptResult(
    val redirectAllowed: Boolean,
    val isVulnerabilityTriggered: Boolean,
    val targetComponent: String,
    val methodSummary: String,
    val details: String,
    val adbPocCommand: String,
    val launchIntent: Intent? = null,
)

// M4
data class ApiValidationResult(
    val httpCode: Int,
    val isSuccessful: Boolean,
    val isVulnerableEndpoint: Boolean,
    val sentAuthor: String,
    val sentComment: String,
    val body: String,
    val assessment: String,
    val replayCurlCommand: String? = null,
)

// M4
data class ValidationAuditItem(
    val area: String,
    val finding: String,
    val statusLabel: String,
    val isRisky: Boolean,
    val detail: String,
)

// M4
data class ValidationAuditReport(
    val summary: String,
    val isSecure: Boolean,
    val items: List<ValidationAuditItem>,
    val analysisHint: String,
)

// M4
interface ValidationClient {
    suspend fun searchNotes(ownerQuery: String): SqlQueryResult
    fun buildWebViewConfig(rawInput: String): WebViewConfig
    fun isUrlAllowedInWebView(url: String): Boolean
    fun buildIntentRedirectDemoIntent(): Intent
    fun evaluateIntentRedirect(incomingIntent: Intent): IntentRedirectAttemptResult
    suspend fun sendCommentToApi(author: String, comment: String): ApiValidationResult
    suspend fun auditValidationSecurity(): ValidationAuditReport
}
