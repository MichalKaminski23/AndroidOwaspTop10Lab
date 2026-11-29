package pl.polsl.owasplab.m4_validation

import android.content.Context
import android.content.Intent
import android.database.sqlite.SQLiteException
import android.util.Log
import androidx.core.content.IntentCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import pl.polsl.owasplab.BuildConfig

// M4
object ValidationClientFactory {
    fun create(context: Context): ValidationClient =
        VulnerableValidationClient(context.applicationContext)
}

// M4: brak walidacji wejścia/wyjścia (SQLi rawQuery, WebView JS + Bridge, Intent Redirection, surowy backend)
private class VulnerableValidationClient(
    private val context: Context,
) : ValidationClient {

    companion object {
        private const val TAG = "OWASP_M4"
        private const val BRIDGE_SECRET = "M4_WEBVIEW_INTERNAL_SECRET_2026"
    }

    private val dbHelper by lazy { M4NotesDbHelper(context) }
    private val client = OkHttpClient.Builder().build()
    private val baseUrl = BuildConfig.BASE_URL

    override suspend fun searchNotes(ownerQuery: String): SqlQueryResult =
        withContext(Dispatchers.IO) {
            try {
                val (executedSql, rows) = dbHelper.queryNotesUnsafe(ownerQuery)
                Log.d(TAG, "Wykonano surowe zapytanie SQLite: $executedSql (wyników: ${rows.size})")
                val leakedPrivate = rows.any { it.isPrivate }
                SqlQueryResult(
                    isVulnerableQuery = true,
                    executedQuery = executedSql,
                    inputRejected = false,
                    records = rows,
                    assessment = if (leakedPrivate) {
                        "PODATNOŚĆ SQL INJECTION! Konkatenacja ciągu '$ownerQuery' zmieniła logikę klauzuli WHERE i ujawniła prywatne rekordy (is_private=1)."
                    } else {
                        "Zapytanie wykonano przez rawQuery() ze sklejeniem stringa (podatne na SQLi przy apostrofach)."
                    },
                    sqlInjectionHint = "Spróbuj wejścia: ' OR '1'='1 lub ' OR 1=1 --, aby zrzucić tajne wiersze administratora.",
                )
            } catch (e: SQLiteException) {
                SqlQueryResult(
                    isVulnerableQuery = true,
                    executedQuery = "BŁĄD SKŁADNI SQL dla wejścia: $ownerQuery",
                    inputRejected = false,
                    records = emptyList(),
                    assessment = "Błąd parsera SQLite (${e.message}) — dowód bezpośredniej interpolacji wejścia w zapytaniu SQL!",
                    sqlInjectionHint = "Użyj zbalansowanego payloadu: ' OR '1'='1",
                )
            }
        }

    override fun buildWebViewConfig(rawInput: String): WebViewConfig {
        val html = """
            <html>
            <body style="font-family:sans-serif;padding:10px;background:#ffffff;color:#111827;">
                <h4 style="margin:0 0 8px 0;">Podgląd komentarza (surowy HTML):</h4>
                <div style="padding:8px;border:1px solid #d1d5db;border-radius:6px;">$rawInput</div>
            </body>
            </html>
        """.trimIndent()
        return WebViewConfig(
            javaScriptEnabled = true,
            allowFileAccess = true,
            exposeJsBridge = true,
            htmlEncodedInput = false,
            renderedHtml = html,
            securityAssessment = "PODATNOŚĆ WEBVIEW: włączony JavaScript, allowFileAccess=true, brak kodowania HTML oraz wyeksponowany obiekt AndroidBridge.",
            bridgeSecret = BRIDGE_SECRET,
        )
    }

    override fun isUrlAllowedInWebView(url: String): Boolean = true

    override fun buildIntentRedirectDemoIntent(): Intent {
        val maliciousNestedIntent = Intent(context, M4InternalSecretActivity::class.java).apply {
            putExtra(
                M4InternalSecretActivity.EXTRA_ATTACKER_NOTE,
                "Przekazano z niezweryfikowanego Intentu przez M4RedirectTrampolineActivity",
            )
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        return Intent(context, M4RedirectTrampolineActivity::class.java).apply {
            putExtra(M4RedirectTrampolineActivity.EXTRA_NEXT_INTENT, maliciousNestedIntent)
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

        val targetIntent = nestedParcelable
            ?: targetClass?.let { cls ->
                Intent().setClassName(context.packageName, cls).apply {
                    putExtra(
                        M4InternalSecretActivity.EXTRA_ATTACKER_NOTE,
                        incomingIntent.getStringExtra(M4InternalSecretActivity.EXTRA_ATTACKER_NOTE)
                            ?: "Przekierowano przez ADB (extra_target_class)",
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

        if (targetIntent == null) {
            return IntentRedirectAttemptResult(
                redirectAllowed = false,
                isVulnerabilityTriggered = true,
                targetComponent = "(brak zagnieżdżonego Intentu)",
                methodSummary = "Eksportowana trampolina bez walidacji (gotowa do ataku)",
                details = "Brak EXTRA_NEXT_INTENT lub EXTRA_REDIRECT_URI w wywołaniu. Przekaż URI przez ADB, aby otworzyć prywatny ekran M4InternalSecretActivity.",
                adbPocCommand = pocCmd,
                launchIntent = null,
            )
        }

        // Podatność M4 (Intent Redirection): uruchomienie obcego Intentu bez weryfikacji komponentu, pakietu i flag URI
        Log.d(TAG, "Przekierowanie bez walidacji do: ${targetIntent.component}")
        return IntentRedirectAttemptResult(
            redirectAllowed = true,
            isVulnerabilityTriggered = true,
            targetComponent = targetIntent.component?.flattenToShortString()
                ?: targetIntent.toString(),
            methodSummary = "Przekazano niezweryfikowany Intent do startActivity()",
            details = "Trampolina przekierowała wywołanie bez sprawdzenia component/package ani flag FLAG_GRANT_READ_URI_PERMISSION.",
            adbPocCommand = pocCmd,
            launchIntent = targetIntent,
        )
    }

    override suspend fun sendCommentToApi(author: String, comment: String): ApiValidationResult =
        withContext(Dispatchers.IO) {
            val payload = JSONObject().apply {
                put("author", author)
                put("comment", comment)
            }.toString()

            val request = Request.Builder()
                .url("$baseUrl/api/m4/unsecure/comment-preview")
                .post(payload.toRequestBody("application/json".toMediaType()))
                .build()

            client.newCall(request).execute().use { response ->
                val body = response.body.string()
                val poc =
                    "Invoke-RestMethod -Uri \"http://localhost:8000/api/m4/unsecure/file-preview?filename=../../core/config.py\""
                ApiValidationResult(
                    httpCode = response.code,
                    isSuccessful = response.isSuccessful,
                    isVulnerableEndpoint = true,
                    sentAuthor = author,
                    sentComment = comment,
                    body = body,
                    assessment = "PODATNE API: endpoint /api/m4/unsecure/comment-preview przyjął niezweryfikowane znaki i odbił surowy HTML bez kodowania wyjścia.",
                    replayCurlCommand = poc,
                )
            }
        }

    override suspend fun auditValidationSecurity(): ValidationAuditReport =
        ValidationAuditReport(
            summary = "ZAGROŻENIE (M4): Brak walidacji danych wejściowych/wyjściowych zarówno lokalnie, jak i w API.",
            isSecure = false,
            items = listOf(
                ValidationAuditItem(
                    area = "1. Baza SQLite (SQL Injection)",
                    finding = "Bezpośrednia konkatenacja SQL w rawQuery()",
                    statusLabel = "PODATNE",
                    isRisky = true,
                    detail = $$"M4NotesDbHelper.queryNotesUnsafe() skleja ciąg owner = '$rawOwnerInput', umożliwiając zrzut tajnych wierszy przez ' OR '1'='1.",
                ),
                ValidationAuditItem(
                    area = "2. WebView (XSS i JS Bridge)",
                    finding = "javaScriptEnabled=true + @JavascriptInterface AndroidBridge",
                    statusLabel = "PODATNE",
                    isRisky = true,
                    detail = "Wejście HTML nie jest kodowane (brak htmlEncode), co pozwala wykonać dowolny JS i odczytać sekret z AndroidBridge.",
                ),
                ValidationAuditItem(
                    area = "3. Intent Redirection",
                    finding = "Eksportowana trampolina wywołuje startActivity(nestedIntent) w ciemno",
                    statusLabel = "PODATNE",
                    isRisky = true,
                    detail = "Zewnętrzny wywołujący może wymusić otwarcie prywatnej aktywności M4InternalSecretActivity (exported=false) oraz nadużyć flag URI.",
                ),
                ValidationAuditItem(
                    area = "4. Backend API (XSS / Path Traversal)",
                    finding = "/api/m4/unsecure/* bez walidacji Pydantic i html.escape()",
                    statusLabel = "PODATNE",
                    isRisky = true,
                    detail = "Serwer odbija surowy HTML i akceptuje ścieżki '../' w /api/m4/unsecure/file-preview.",
                ),
            ),
            analysisHint = "Uruchom atak SQLi (' OR '1'='1), otwórz WebView XSS oraz wywołaj trampolinę Intentów przez ADB, a następnie porównaj z wariantem OWASP Sec.",
        )
}
