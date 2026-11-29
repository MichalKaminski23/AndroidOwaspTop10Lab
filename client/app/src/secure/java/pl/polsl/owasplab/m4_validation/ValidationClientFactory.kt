package pl.polsl.owasplab.m4_validation

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import androidx.core.content.IntentCompat
import androidx.core.content.IntentSanitizer
import androidx.core.net.toUri
import androidx.core.text.htmlEncode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import pl.polsl.owasplab.BuildConfig
import pl.polsl.owasplab.utils.SecureOkHttpProvider

// M4
object ValidationClientFactory {
    fun create(context: Context): ValidationClient =
        SecureValidationClient(context.applicationContext)
}

// M4: ścisła walidacja wejścia (whitelist), zapytania parametryzowane, bezpieczny WebView i IntentSanitizer
private class SecureValidationClient(
    private val context: Context,
) : ValidationClient {

    companion object {
        private val OWNER_ALLOWLIST_REGEX = Regex("^[a-zA-Z0-9_.-]{1,32}$")
        private val ALLOWED_WEBVIEW_HOSTS = setOf("localhost", "127.0.0.1", "polsl.pl")
    }

    private val dbHelper by lazy { M4NotesDbHelper(context) }
    private val client by lazy { SecureOkHttpProvider.createPinnedClient(context) }
    private val baseUrl = BuildConfig.BASE_URL

    override suspend fun searchNotes(ownerQuery: String): SqlQueryResult =
        withContext(Dispatchers.IO) {
            val trimmed = ownerQuery.trim()
            if (!OWNER_ALLOWLIST_REGEX.matches(trimmed)) {
                return@withContext SqlQueryResult(
                    isVulnerableQuery = false,
                    executedQuery = "ODRZUCONO NA WALIDACJI WEJŚCIA (whitelist: ^[a-zA-Z0-9_.-]{1,32}$)\n" +
                            "Zapytanie docelowe: SQLiteQueryBuilder(strict=true) WHERE is_private = 0 AND owner = ?",
                    inputRejected = true,
                    records = emptyList(),
                    assessment = "BEZPIECZNE: Biała lista znaków odrzuciła podejrzane wejście '$ownerQuery', zanim trafiło do bazy. Warstwa SQLite używa ponadto bindowanych parametrów '?'.",
                    sqlInjectionHint = "Wpisz poprawną nazwę właściciela (np. 'janek'), aby odczytać dozwolone notatki publiczne.",
                )
            }

            val rows = dbHelper.queryNotesSafe(trimmed)
            SqlQueryResult(
                isVulnerableQuery = false,
                executedQuery = "SQLiteQueryBuilder(strict=true): SELECT id, owner, title, content, is_private, secret_flag " +
                        "FROM notes WHERE is_private = 0 AND owner = ? [arg=\"$trimmed\"]",
                inputRejected = false,
                records = rows,
                assessment = "BEZPIECZNE: Zapytanie parametryzowane z trybem ścisłym SQLiteQueryBuilder uniemożliwia zmianę struktury SQL.",
            )
        }

    override fun buildWebViewConfig(rawInput: String): WebViewConfig {
        val encodedInput = rawInput.htmlEncode()
        val html = """
            <html>
            <body style="font-family:sans-serif;padding:10px;background:#ffffff;color:#111827;">
                <h4 style="margin:0 0 8px 0;">Podgląd komentarza (kodowany bezpiecznie):</h4>
                <div style="padding:8px;border:1px solid #bbf7d0;background:#f0fdf4;border-radius:6px;">$encodedInput</div>
            </body>
            </html>
        """.trimIndent()
        return WebViewConfig(
            javaScriptEnabled = false,
            allowFileAccess = false,
            exposeJsBridge = false,
            htmlEncodedInput = true,
            renderedHtml = html,
            securityAssessment = "BEZPIECZNE: Wyłączono JavaScript i dostęp do plików (allowFileAccess=false), usunięto @JavascriptInterface oraz zakodowano znaki HTML (TextUtils.htmlEncode).",
            bridgeSecret = null,
        )
    }

    override fun isUrlAllowedInWebView(url: String): Boolean {
        val parsed = runCatching { url.toUri() }.getOrNull() ?: return false
        return parsed.scheme.equals("https", ignoreCase = true) &&
                parsed.host?.lowercase() in ALLOWED_WEBVIEW_HOSTS
    }

    override fun buildIntentRedirectDemoIntent(): Intent {
        // Wysyłamy ten sam złośliwy Intent testowy co w wariancie vulnerable, aby udowodnić blokadę po stronie odbiorcy
        val untrustedNestedIntent = Intent(context, M4InternalSecretActivity::class.java).apply {
            putExtra(
                M4InternalSecretActivity.EXTRA_ATTACKER_NOTE,
                "Próba ataku Intent Redirection na wariant secure",
            )
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        return Intent(context, M4RedirectTrampolineActivity::class.java).apply {
            putExtra(M4RedirectTrampolineActivity.EXTRA_NEXT_INTENT, untrustedNestedIntent)
        }
    }

    override fun evaluateIntentRedirect(incomingIntent: Intent): IntentRedirectAttemptResult {
        val nestedParcelable = IntentCompat.getParcelableExtra(
            incomingIntent,
            M4RedirectTrampolineActivity.EXTRA_NEXT_INTENT,
            Intent::class.java,
        )
        val redirectUriString =
            incomingIntent.getStringExtra(M4RedirectTrampolineActivity.EXTRA_REDIRECT_URI)
                ?: incomingIntent.dataString
        val targetClass =
            incomingIntent.getStringExtra(M4RedirectTrampolineActivity.EXTRA_TARGET_CLASS)

        val candidateIntent = nestedParcelable
            ?: targetClass?.let { cls ->
                Intent().setClassName(context.packageName, cls).apply {
                    putExtra(
                        M4InternalSecretActivity.EXTRA_ATTACKER_NOTE,
                        incomingIntent.getStringExtra(M4InternalSecretActivity.EXTRA_ATTACKER_NOTE)
                            ?: "Próba przekierowania przez ADB",
                    )
                }
            }
            ?: redirectUriString?.let { uriStr ->
                runCatching { Intent.parseUri(uriStr, Intent.URI_INTENT_SCHEME) }.getOrNull()
            }

        val pocCmd =
            "adb shell am start -n ${context.packageName}/${M4RedirectTrampolineActivity::class.java.name} " +
                    "--es ${M4RedirectTrampolineActivity.EXTRA_TARGET_CLASS} ${M4InternalSecretActivity::class.java.name} " +
                    "--es ${M4InternalSecretActivity.EXTRA_ATTACKER_NOTE} ADB_POC"

        if (candidateIntent == null) {
            return IntentRedirectAttemptResult(
                redirectAllowed = false,
                isVulnerabilityTriggered = false,
                targetComponent = "(brak docelowego Intentu)",
                methodSummary = "Zabezpieczona trampolina z IntentSanitizer",
                details = "Brak przekazanego zagnieżdżonego Intentu; weryfikacja biała listą komponentów gotowa.",
                adbPocCommand = pocCmd,
                launchIntent = null,
            )
        }

        val requestedTarget =
            candidateIntent.component?.flattenToShortString() ?: candidateIntent.toString()

        // Zabezpieczenie zgodne z OWASP / Android Intent Security: IntentSanitizer z jawną białą listą
        // Nie wywołujemy allowFlags() -> FLAG_GRANT_READ_URI_PERMISSION zostaje odrzucone,
        // a jedynym dozwolonym komponentem jest publiczny ekran M4ValidationActivity.
        return try {
            val sanitized = IntentSanitizer.Builder()
                .allowComponent(ComponentName(context, M4ValidationActivity::class.java))
                .allowPackage(context.packageName)
                .allowAction(Intent.ACTION_VIEW)
                .build()
                .sanitizeByThrowing(candidateIntent)

            sanitized.selector = null

            IntentRedirectAttemptResult(
                redirectAllowed = true,
                isVulnerabilityTriggered = false,
                targetComponent = requestedTarget,
                methodSummary = "Intent przeszedł kontrolę IntentSanitizer",
                details = "Dozwolony komponent przeszedł weryfikację białej listy.",
                adbPocCommand = pocCmd,
                launchIntent = sanitized,
            )
        } catch (e: SecurityException) {
            IntentRedirectAttemptResult(
                redirectAllowed = false,
                isVulnerabilityTriggered = false,
                targetComponent = requestedTarget,
                methodSummary = "ZABLOKOWANO Intent Redirection przez IntentSanitizer!",
                details = "IntentSanitizer.sanitizeByThrowing() odrzucił nieautoryzowane przekierowanie do prywatnego komponentu lub zakazane flagi URI.\nSzczegóły: ${e.message}",
                adbPocCommand = pocCmd,
                launchIntent = null,
            )
        }
    }

    override suspend fun sendCommentToApi(author: String, comment: String): ApiValidationResult =
        withContext(Dispatchers.IO) {
            val payload = JSONObject().apply {
                put("author", author)
                put("comment", comment)
            }.toString()

            val request = Request.Builder()
                .url("$baseUrl/api/m4/secure/comment-preview")
                .post(payload.toRequestBody("application/json".toMediaType()))
                .build()

            client.newCall(request).execute().use { response ->
                val body = response.body.string()
                val poc =
                    "curl.exe --cacert C:\\Users\\Michal\\AndroidOwaspTop10Lab\\server\\certs\\cert.pem \"https://localhost:8443/api/m4/secure/file-preview?filename=../../core/config.py\""
                val assessment = if (response.code == 422) {
                    "BEZPIECZNE API (HTTP 422): Schemat Pydantic odrzucił pole author='$author' niespełniające białej listy ^[a-zA-Z0-9_.-]+$."
                } else {
                    "BEZPIECZNE API (HTTP ${response.code}): Wejście zwalidowano po stronie serwera, a znaki HTML w comment zakodowano przez html.escape()."
                }
                ApiValidationResult(
                    httpCode = response.code,
                    isSuccessful = response.isSuccessful,
                    isVulnerableEndpoint = false,
                    sentAuthor = author,
                    sentComment = comment,
                    body = body,
                    assessment = assessment,
                    replayCurlCommand = poc,
                )
            }
        }

    override suspend fun auditValidationSecurity(): ValidationAuditReport =
        ValidationAuditReport(
            summary = "ZABEZPIECZONO (M4): Walidacja wejścia (whitelist), kodowanie wyjścia i izolacja komponentów aktywne.",
            isSecure = true,
            items = listOf(
                ValidationAuditItem(
                    area = "1. Baza SQLite (SQL Injection)",
                    finding = "Biała lista znaków + SQLiteQueryBuilder(strict=true) + '?'",
                    statusLabel = "ZABEZPIECZONE",
                    isRisky = false,
                    detail = "M4NotesDbHelper.queryNotesSafe() używa parametrów bindowanych i odrzuca znaki spoza białej listy ^[a-zA-Z0-9_.-]{1,32}$.",
                ),
                ValidationAuditItem(
                    area = "2. WebView (XSS i JS Bridge)",
                    finding = "javaScriptEnabled=false, brak JS Bridge, TextUtils.htmlEncode()",
                    statusLabel = "ZABEZPIECZONE",
                    isRisky = false,
                    detail = "Treść HTML jest kodowana encjami przed załadowaniem, a WebViewClient dopuszcza wyłącznie białą listę hostów HTTPS.",
                ),
                ValidationAuditItem(
                    area = "3. Intent Redirection",
                    finding = "IntentSanitizer.Builder().allowComponent(...).sanitizeByThrowing()",
                    statusLabel = "ZABEZPIECZONE",
                    isRisky = false,
                    detail = "Blokuje przekierowanie do prywatnego M4InternalSecretActivity oraz odrzuca flagi FLAG_GRANT_READ_URI_PERMISSION.",
                ),
                ValidationAuditItem(
                    area = "4. Backend API (XSS / Path Traversal)",
                    finding = "Pydantic pattern + html.escape() + whitelist nazw plików",
                    statusLabel = "ZABEZPIECZONE",
                    isRisky = false,
                    detail = "Endpoint /api/m4/secure/* odrzuca błędne dane kodem HTTP 422/400 oraz blokuje sekwencje '../' w ścieżkach plików.",
                ),
            ),
            analysisHint = "Sprawdź zablokowanie payloadu ' OR '1'='1 (lokalnie i przez HTTP 422 w API), neutralizację <img onerror=...> oraz blokadę IntentSanitizer.",
        )
}
