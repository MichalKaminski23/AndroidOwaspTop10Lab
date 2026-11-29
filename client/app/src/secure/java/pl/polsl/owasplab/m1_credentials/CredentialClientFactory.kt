@file:Suppress("DEPRECATION")

package pl.polsl.owasplab.m1_credentials

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import pl.polsl.owasplab.BuildConfig
import pl.polsl.owasplab.utils.SecureOkHttpProvider

// M1
object CredentialClientFactory {
    fun create(context: Context): CredentialClient =
        SecureCredentialClient(context.applicationContext)
}

// M1: brak statycznych sekretów w APK; dynamiczny token z serwera zapisywany w EncryptedSharedPreferences (Keystore)
private class SecureCredentialClient(
    private val context: Context,
) : CredentialClient {

    companion object {
        private const val PREFS_NAME = "m1_secure_session"
        private const val KEY_SESSION_TOKEN = "dynamic_bearer_token"
        private const val KEY_SESSION_USER = "session_username"
    }

    private val baseUrl = BuildConfig.BASE_URL
    private val client by lazy { SecureOkHttpProvider.createPinnedClient(context) }

    private val masterKey: MasterKey by lazy {
        MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
    }

    private val securePrefs: SharedPreferences by lazy {
        EncryptedSharedPreferences.create(
            context,
            PREFS_NAME,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
        )
    }

    override suspend fun authenticate(username: String, password: String): CredentialAuthResult =
        withContext(Dispatchers.IO) {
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
                    securePrefs.edit(commit = true) {
                        putString(KEY_SESSION_TOKEN, token)
                            .putString(KEY_SESSION_USER, username)
                    }
                    CredentialAuthResult(
                        success = true,
                        httpCode = response.code,
                        methodLabel = "POST /api/m1/session-token (HTTPS + Pinning)",
                        tokenPreview = maskToken(token),
                        message = body,
                    )
                } else {
                    CredentialAuthResult(
                        success = false,
                        httpCode = response.code,
                        methodLabel = "POST /api/m1/session-token (brak lokalnego backdoora)",
                        tokenPreview = "",
                        message = body,
                    )
                }
            }
        }

    override suspend fun callServiceApi(): ServiceCallResult = withContext(Dispatchers.IO) {
        val token = securePrefs.getString(KEY_SESSION_TOKEN, "").orEmpty()
        val requestBuilder = Request.Builder()
            .url("$baseUrl/api/m1/secure-service-data")

        if (token.isNotBlank()) {
            requestBuilder.addHeader("Authorization", "Bearer $token")
        }

        val credentialLabel = if (token.isBlank()) {
            "(brak aktywnego tokenu sesji – oczekiwane HTTP 401)"
        } else {
            "Authorization: Bearer ${maskToken(token)} (z EncryptedSharedPreferences)"
        }

        client.newCall(requestBuilder.build()).execute().use { response ->
            ServiceCallResult(
                code = response.code,
                isSuccessful = response.isSuccessful,
                body = response.body.string(),
                usedCredentialLabel = credentialLabel,
                replayCurlCommand = null,
            )
        }
    }

    override suspend fun auditCredentials(): CredentialAuditReport = withContext(Dispatchers.IO) {
        val activeToken = securePrefs.getString(KEY_SESSION_TOKEN, "").orEmpty()
        val activeUser = securePrefs.getString(KEY_SESSION_USER, "").orEmpty()

        val sessionStatus = if (activeToken.isBlank()) {
            "(brak aktywnej sesji – wymagane logowanie do backendu)"
        } else {
            "${maskToken(activeToken)} (użytkownik: $activeUser, szyfrowane w Keystore)"
        }

        CredentialAuditReport(
            summary = "Brak twardo zakodowanych kluczy API, haseł i backdoorów w kodzie oraz zasobach APK.",
            isSecure = true,
            items = listOf(
                CredentialAuditItem(
                    source = "Kod Kotlin / DEX (SecureCredentialClient)",
                    keyName = "Statyczne klucze API / hasła",
                    valuePreview = "BRAK (0 zaszytych sekretów)",
                    riskNote = "Dekompilacja w JADX nie ujawnia żadnych kluczy uwierzytelniających ani kont serwisowych.",
                ),
                CredentialAuditItem(
                    source = "Zasoby XML (res/values/strings.xml)",
                    keyName = "Tokeny zapasowe w zasobach",
                    valuePreview = "BRAK",
                    riskNote = "Plik strings.xml zawiera wyłącznie nazwę aplikacji (OWASP Sec).",
                ),
                CredentialAuditItem(
                    source = "EncryptedSharedPreferences + Android Keystore",
                    keyName = KEY_SESSION_TOKEN,
                    valuePreview = sessionStatus,
                    riskNote = "Wyłącznie krótkotrwały token wydany dynamicznie przez serwer po uwierzytelnieniu.",
                ),
            ),
            analysisHint = "Po dekompilacji APK w JADX-GUI brak jakichkolwiek stałych kluczy – bez zalogowania endpoint /api/m1/secure-service-data zwraca HTTP 401.",
        )
    }

    override suspend fun clearSession(): String = withContext(Dispatchers.IO) {
        val token = securePrefs.getString(KEY_SESSION_TOKEN, "").orEmpty()
        if (token.isNotBlank()) {
            runCatching {
                val request = Request.Builder()
                    .url("$baseUrl/api/m1/session-token")
                    .delete()
                    .addHeader("Authorization", "Bearer $token")
                    .build()
                client.newCall(request).execute().close()
            }
        }
        securePrefs.edit(commit = true) { clear() }
        "Unieważniono sesję oraz wyczyszczono zaszyfrowany token w EncryptedSharedPreferences. Ponowne wywołanie API wymaga logowania."
    }

    private fun maskToken(token: String): String {
        if (token.length <= 10) return "***"
        return "${token.take(6)}...${token.takeLast(4)}"
    }
}
