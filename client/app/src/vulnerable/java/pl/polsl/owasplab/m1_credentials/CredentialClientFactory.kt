package pl.polsl.owasplab.m1_credentials

import android.content.Context
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import pl.polsl.owasplab.BuildConfig
import pl.polsl.owasplab.R

// M1
object CredentialClientFactory {
    fun create(context: Context): CredentialClient =
        VulnerableCredentialClient(context.applicationContext)
}

// M1: celowe błędy zarządzania poświadczeniami (hardcoded API key, sekret HMAC, backdoor i Logcat)
private class VulnerableCredentialClient(
    private val context: Context,
) : CredentialClient {

    companion object {
        private const val TAG = "OWASP_M1"
        private const val HARDCODED_API_KEY = "owasp_lab_live_api_key_9f8a7b6c5d4e3f2a"
        private const val SERVICE_HMAC_SECRET = "SuperSecretBackendKey!2026"
        private const val BACKDOOR_USER = "support_admin"
        private const val BACKDOOR_PASS = "OwaspSupport#2026!"
    }

    private val client = OkHttpClient.Builder().build()
    private val baseUrl = BuildConfig.BASE_URL
    private var sessionToken: String? = null

    override suspend fun authenticate(username: String, password: String): CredentialAuthResult =
        withContext(Dispatchers.IO) {
            // Podatność M1: jawne logowanie poświadczeń oraz statycznego klucza API w Logcat
            Log.d(
                TAG,
                "Logowanie user=$username pass=$password apiKey=$HARDCODED_API_KEY hmac=$SERVICE_HMAC_SECRET"
            )

            // Podatność M1: lokalne konto serwisowe (backdoor) zaszyte w kodzie aplikacji
            if (username == BACKDOOR_USER && password == BACKDOOR_PASS) {
                val backupToken = context.getString(R.string.m1_backup_api_token)
                sessionToken = backupToken
                return@withContext CredentialAuthResult(
                    success = true,
                    httpCode = null,
                    methodLabel = "Lokalny backdoor serwisowy (offline)",
                    tokenPreview = backupToken,
                    message = "Zalogowano za pomocą twardo zakodowanego konta '$BACKDOOR_USER' bez kontaktu z serwerem!",
                    isBackdoor = true,
                )
            }

            val payload = JSONObject().apply {
                put("username", username)
                put("password", password)
            }.toString()

            val request = Request.Builder()
                .url("$baseUrl/api/m1/session-token")
                .post(payload.toRequestBody("application/json".toMediaType()))
                .build()

            client.newCall(request).execute().use { response ->
                val body = response.body.string()
                if (response.isSuccessful) {
                    val token = runCatching { JSONObject(body).optString("token", "") }.getOrDefault("")
                    sessionToken = token
                    CredentialAuthResult(
                        success = true,
                        httpCode = response.code,
                        methodLabel = "POST /api/m1/session-token + stały klucz w APK",
                        tokenPreview = token,
                        message = body,
                    )
                } else {
                    CredentialAuthResult(
                        success = false,
                        httpCode = response.code,
                        methodLabel = "POST /api/m1/session-token",
                        tokenPreview = "",
                        message = body,
                    )
                }
            }
        }

    override suspend fun callServiceApi(): ServiceCallResult = withContext(Dispatchers.IO) {
        // Podatność M1: aplikacja wysyła statyczny X-API-Key zaszyty w kodzie nawet bez zalogowanego użytkownika
        Log.d(TAG, "Wywołanie /api/m1/unsecure-service-data z zaszytym X-API-Key=$HARDCODED_API_KEY")

        val request = Request.Builder()
            .url("$baseUrl/api/m1/unsecure-service-data")
            .addHeader("X-API-Key", HARDCODED_API_KEY)
            .build()

        client.newCall(request).execute().use { response ->
            val body = response.body.string()
            ServiceCallResult(
                code = response.code,
                isSuccessful = response.isSuccessful,
                body = body,
                usedCredentialLabel = "X-API-Key: $HARDCODED_API_KEY (stały klucz z DEX)",
                replayCurlCommand = "curl.exe -s $baseUrl/api/m1/unsecure-service-data -H \"X-API-Key: $HARDCODED_API_KEY\"",
            )
        }
    }

    override suspend fun auditCredentials(): CredentialAuditReport = withContext(Dispatchers.IO) {
        val xmlToken = context.getString(R.string.m1_backup_api_token)
        val ramSessionState = if (sessionToken.isNullOrBlank()) {
            "brak aktywnego tokenu użytkownika w RAM"
        } else {
            "aktywny token w RAM ($sessionToken)"
        }
        CredentialAuditReport(
            summary = "Wykryto 4 twardo zakodowane sekrety i backdoor w kodzie oraz zasobach APK!",
            isSecure = false,
            items = listOf(
                CredentialAuditItem(
                    source = "Kod Kotlin / DEX (VulnerableCredentialClient)",
                    keyName = "HARDCODED_API_KEY",
                    valuePreview = HARDCODED_API_KEY,
                    riskNote = "Klucz API dostępny w JADX po dekompilacji APK – umożliwia wywołania spoza aplikacji.",
                ),
                CredentialAuditItem(
                    source = "Kod Kotlin / DEX (VulnerableCredentialClient)",
                    keyName = "SERVICE_HMAC_SECRET",
                    valuePreview = SERVICE_HMAC_SECRET,
                    riskNote = "Sekret kryptograficzny zaszyty na stałe w kodzie bajtowym DEX.",
                ),
                CredentialAuditItem(
                    source = "Zasoby XML (res/values/strings.xml)",
                    keyName = "m1_backup_api_token",
                    valuePreview = xmlToken,
                    riskNote = "Token możliwy do odczytania bezpośrednio po rozpakowaniu APK narzędziem apktool.",
                ),
                CredentialAuditItem(
                    source = "Logika autoryzacji (offline fallback)",
                    keyName = "BACKDOOR_USER / BACKDOOR_PASS",
                    valuePreview = "$BACKDOOR_USER / $BACKDOOR_PASS",
                    riskNote = "Ukryte konto serwisowe omijające serwer i przyznające lokalny dostęp.",
                ),
            ),
            analysisHint = "Stan sesji: $ramSessionState. Sprawdź logi w Logcat (tag OWASP_M1) lub zdekompiluj APK w JADX-GUI, szukając 'VulnerableCredentialClient' i 'm1_backup_api_token'.",
        )
    }

    override suspend fun clearSession(): String = withContext(Dispatchers.IO) {
        sessionToken = null
        "Wyczyszczono token sesji użytkownika w pamięci, ale twardo zakodowany klucz X-API-Key w kodzie APK nadal działa!"
    }
}
