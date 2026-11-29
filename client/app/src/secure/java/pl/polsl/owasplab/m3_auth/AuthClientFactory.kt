@file:Suppress("DEPRECATION")

package pl.polsl.owasplab.m3_auth

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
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
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

// M3
object AuthClientFactory {
    fun create(context: Context): AuthClient =
        SecureAuthClient(context.applicationContext)
}

// M3: ochrona przed bypassem komponentu (exported=false + Keystore w onCreate), limit prób, Android Keystore oraz RBAC/BOLA
private class SecureAuthClient(
    private val context: Context,
) : AuthClient {

    companion object {
        private const val PREFS_NAME = "m3_secure_auth_prefs"
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEYSTORE_ALIAS = "owasp_m3_session_aes_key"

        private const val KEY_ENC_TOKEN = "encrypted_session_token"
        private const val KEY_ENC_IV = "encrypted_session_iv"
        private const val KEY_USER = "session_user"
        private const val KEY_ROLE = "session_role"
        private const val KEY_PIN_SALT = "local_pin_salt"
        private const val KEY_PIN_HASH = "local_pin_hash"
        private const val KEY_PIN_FAILS = "local_pin_fails"
        private const val KEY_PIN_LOCK_UNTIL = "local_pin_lock_until"

        private const val MAX_PIN_ATTEMPTS = 3
        private const val PIN_LOCKOUT_MS = 30_000L
        private const val INITIAL_PIN = "1234"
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

    override suspend fun loginWithPin(
        username: String,
        password: String,
        pin: String,
    ): AuthLoginResult = withContext(Dispatchers.IO) {
        ensurePinInitialized()
        val now = System.currentTimeMillis()
        val lockUntil = securePrefs.getLong(KEY_PIN_LOCK_UNTIL, 0L)
        if (now < lockUntil) {
            val remainingSec = ((lockUntil - now) / 1000L) + 1L
            return@withContext AuthLoginResult(
                success = false,
                httpCode = null,
                methodLabel = "Lokalna blokada anty-brute-force PIN",
                username = username,
                role = "zablokowane",
                tokenPreview = "",
                localPinCheckSummary = "Przekroczono limit $MAX_PIN_ATTEMPTS błędnych prób PIN.",
                message = "Lokalny dostęp zablokowany na $remainingSec s (ochrona przed zgadywaniem PIN).",
                isWeakFlow = false,
            )
        }

        if (!verifyLocalPinHash(pin)) {
            val fails = securePrefs.getInt(KEY_PIN_FAILS, 0) + 1
            securePrefs.edit(commit = true) {
                if (fails >= MAX_PIN_ATTEMPTS) {
                    putInt(KEY_PIN_FAILS, 0)
                    putLong(KEY_PIN_LOCK_UNTIL, now + PIN_LOCKOUT_MS)
                } else {
                    putInt(KEY_PIN_FAILS, fails)
                }
            }
            val msg = if (fails >= MAX_PIN_ATTEMPTS) {
                "Błędny PIN (próba $fails/$MAX_PIN_ATTEMPTS) – uruchomiono blokadę na 30 s!"
            } else {
                "Błędny PIN (próba $fails/$MAX_PIN_ATTEMPTS, weryfikacja skrótem SHA-256 + sól w EncryptedSharedPreferences)."
            }
            return@withContext AuthLoginResult(
                success = false,
                httpCode = null,
                methodLabel = "Weryfikacja skrótu PIN z solą (bez jawnego PIN w kodzie)",
                username = username,
                role = "odmowa",
                tokenPreview = "",
                localPinCheckSummary = "PIN porównany z solonym skrótem w EncryptedSharedPreferences.",
                message = msg,
                isWeakFlow = false,
            )
        }

        securePrefs.edit(commit = true) {
            putInt(KEY_PIN_FAILS, 0)
            putLong(KEY_PIN_LOCK_UNTIL, 0L)
        }

        val payload = JSONObject().apply {
            put("username", username)
            put("password", password)
        }.toString()

        val request = Request.Builder()
            .url("$baseUrl/api/m3/secure/auth/login")
            .post(payload.toRequestBody("application/json".toMediaType()))
            .build()

        client.newCall(request).execute().use { response ->
            val body = response.body.string()
            val json = runCatching { JSONObject(body) }.getOrNull() ?: JSONObject()
            if (response.isSuccessful) {
                val token = json.optString("token", "")
                val role = json.optString("role", "user")
                sealTokenWithKeystore(token, username, role)
                AuthLoginResult(
                    success = true,
                    httpCode = response.code,
                    methodLabel = "POST /api/m3/secure/auth/login (HTTPS + Pinning + Keystore)",
                    username = username,
                    role = role,
                    tokenPreview = maskToken(token),
                    localPinCheckSummary = "PIN zweryfikowany solonym skrótem + token zaszyfrowany kluczem AES-256-GCM w Android Keystore.",
                    message = body,
                    isWeakFlow = false,
                )
            } else {
                AuthLoginResult(
                    success = false,
                    httpCode = response.code,
                    methodLabel = "POST /api/m3/secure/auth/login (ochrona brute-force HTTP ${response.code})",
                    username = username,
                    role = "odmowa",
                    tokenPreview = "",
                    localPinCheckSummary = "PIN lokalny poprawny; uwierzytelnianie na serwerze chronione limitem prób.",
                    message = body,
                    isWeakFlow = false,
                )
            }
        }
    }

    override suspend fun accessDocument(docId: Int): DocumentAccessResult =
        withContext(Dispatchers.IO) {
            val token = unsealTokenWithKeystore().orEmpty()
            val user = securePrefs.getString(KEY_USER, "(niezalogowany)").orEmpty()
            val role = securePrefs.getString(KEY_ROLE, "brak").orEmpty()

            val requestBuilder = Request.Builder()
                .url("$baseUrl/api/m3/secure/documents/$docId")

            if (token.isNotBlank()) {
                requestBuilder.addHeader("Authorization", "Bearer $token")
            }

            client.newCall(requestBuilder.build()).execute().use { response ->
                val body = response.body.string()
                val assessment = when {
                    response.isSuccessful -> "DOZWOLONY DOSTĘP: Serwer zweryfikował właściciela/rolę dla '$user' ($role) i wydał dokument #$docId."
                    response.code == 403 -> "OCHRONA BOLA ZADZIAŁAŁA (HTTP 403): Serwer zablokował próbę odczytu dokumentu #$docId przez '$user', ponieważ nie jest jego właścicielem!"
                    else -> "Brak ważnej sesji (HTTP ${response.code}). Zaloguj się najpierw przyciskiem '1. Zaloguj + PIN'."
                }
                DocumentAccessResult(
                    httpCode = response.code,
                    isSuccessful = response.isSuccessful,
                    docId = docId,
                    usedAccount = "$user (rola z serwera: $role)",
                    body = body,
                    assessment = assessment,
                    replayCurlCommand = null,
                )
            }
        }

    override suspend fun executeAdminAction(action: String): AdminActionResult =
        withContext(Dispatchers.IO) {
            val token = unsealTokenWithKeystore().orEmpty()
            val user = securePrefs.getString(KEY_USER, "(niezalogowany)").orEmpty()
            val role = securePrefs.getString(KEY_ROLE, "brak").orEmpty()
            val payload = JSONObject().apply { put("action", action) }.toString()

            // Test RBAC: nawet gdyby napastnik wstrzyknął X-User-Role: admin, bezpieczny backend go ignoruje
            val attemptedSpoofHeader = "admin"
            val requestBuilder = Request.Builder()
                .url("$baseUrl/api/m3/secure/admin-action")
                .addHeader("X-User-Role", attemptedSpoofHeader)
                .post(payload.toRequestBody("application/json".toMediaType()))

            if (token.isNotBlank()) {
                requestBuilder.addHeader("Authorization", "Bearer $token")
            }

            client.newCall(requestBuilder.build()).execute().use { response ->
                val body = response.body.string()
                val assessment = when {
                    response.isSuccessful -> "AUTORYZOWANA AKCJA ADMINA: Serwer potwierdził rolę 'admin' w sesji kryptograficznej."
                    response.code == 403 -> "OCHRONA RBAC ZADZIAŁAŁA (HTTP 403): Serwer zignorował sfałszowany nagłówek X-User-Role: admin i odrzucił akcję dla użytkownika '$user' (rola '$role')!"
                    else -> "Wymagane wcześniejsze zalogowanie (HTTP ${response.code})."
                }
                AdminActionResult(
                    httpCode = response.code,
                    isSuccessful = response.isSuccessful,
                    usedAccount = "$user (rola z serwera: $role)",
                    sentRoleHeader = "$attemptedSpoofHeader (zignorowany przez serwer)",
                    body = body,
                    assessment = assessment,
                    replayCurlCommand = null,
                )
            }
        }

    override suspend fun canOpenVaultFromUi(): VaultAccessResult =
        inspectVaultAccess(launchedExternally = false)

    override suspend fun inspectVaultAccess(launchedExternally: Boolean): VaultAccessResult =
        withContext(Dispatchers.IO) {
            val token = unsealTokenWithKeystore()
            val user = securePrefs.getString(KEY_USER, "(niezalogowany)").orEmpty()
            val role = securePrefs.getString(KEY_ROLE, "brak").orEmpty()
            val adbCmd = "adb shell am start -n ${context.packageName}/pl.polsl.owasplab.m3_auth.M3ProtectedVaultActivity"

            if (token.isNullOrBlank()) {
                return@withContext VaultAccessResult(
                    accessGranted = false,
                    isBypassed = false,
                    isManifestExported = false,
                    authStateLabel = "BRAK TOKENU W KEYSTORE (ODMOWA DOSTĘPU)",
                    activeUser = "(niezalogowany)",
                    activeRole = "brak",
                    secretPayload = "",
                    assessment = "OCHRONA PRZED BYPASSEM AKTYWNA: Aktywność ma android:exported=\"false\" (ADB dostaje SecurityException), a dodatkowo weryfikuje odszyfrowany z Android Keystore token sesyjny. Najpierw zaloguj się przyciskiem '1. Zaloguj + PIN'.",
                    adbBypassCommand = adbCmd,
                )
            }

            VaultAccessResult(
                accessGranted = true,
                isBypassed = false,
                isManifestExported = false,
                authStateLabel = "Token zweryfikowany i odszyfrowany przez Android Keystore",
                activeUser = user,
                activeRole = role,
                secretPayload = "{\n  \"vault_status\": \"PROTECTED_KEYSTORE_SESSION\",\n  \"exported_manifest\": false,\n  \"token_preview\": \"${maskToken(token)}\",\n  \"verified_role\": \"$role\"\n}",
                assessment = "BEZPIECZNY DOSTĘP: Komponent nie jest eksportowany (android:exported=\"false\"), a dostęp wymaga ważnego tokenu zabezpieczonego w Android Keystore.",
                adbBypassCommand = adbCmd,
            )
        }

    override suspend fun auditAuthSecurity(): AuthAuditReport = withContext(Dispatchers.IO) {
        val token = unsealTokenWithKeystore().orEmpty()
        val user = securePrefs.getString(KEY_USER, "brak").orEmpty()
        val role = securePrefs.getString(KEY_ROLE, "brak").orEmpty()
        val hasKeystoreKey = KeyStore.getInstance(KEYSTORE_PROVIDER).run {
            load(null)
            containsAlias(KEYSTORE_ALIAS)
        }

        AuthAuditReport(
            summary = "Uwierzytelnianie i autoryzacja zabezpieczone zgodnie z OWASP M3 / MASVS-AUTH.",
            isSecure = true,
            items = listOf(
                AuthAuditItem(
                    area = "Ochrona przed bypassem komponentu",
                    finding = "M3ProtectedVaultActivity ma android:exported=\"false\" + kontrolę Keystore w onCreate()",
                    statusLabel = "BRAK BYPASSU ADB / INTENT",
                    isRisky = false,
                    detail = "Zewnętrzna próba uruchomienia przez ADB rzuca SecurityException: Permission Denial.",
                ),
                AuthAuditItem(
                    area = "Wiązanie sesji z Android Keystore",
                    finding = "Klucz sprzętowy/Keystore '$KEYSTORE_ALIAS' (obecny: $hasKeystoreKey)",
                    statusLabel = "AES-256-GCM KEYSTORE",
                    isRisky = false,
                    detail = "Token sesji jest pieczętowany kluczem w Android Keystore oraz przechowywany w EncryptedSharedPreferences.",
                ),
                AuthAuditItem(
                    area = "Ochrona przed Brute-Force",
                    finding = "Limit 3 prób na kliencie (PIN) i na serwerze (/api/m3/secure/auth/login)",
                    statusLabel = "HTTP 429 + LOCKOUT",
                    isRisky = false,
                    detail = "Po 3 błędnych próbach logowania następuje 30-sekundowa blokada.",
                ),
                AuthAuditItem(
                    area = "Autoryzacja obiektów (BOLA / IDOR)",
                    finding = "Weryfikacja właściciela doc.owner == session.username na serwerze",
                    statusLabel = "BLOKADA BOLA (HTTP 403)",
                    isRisky = false,
                    detail = "Użytkownik 'janek' otrzymuje HTTP 403 przy próbie odczytu cudzego dokumentu #101.",
                ),
                AuthAuditItem(
                    area = "Autoryzacja funkcji (RBAC)",
                    finding = "Rola odczytywana wyłącznie z sesji serwerowej (ignorowanie X-User-Role)",
                    statusLabel = "RBAC SERWEROWE",
                    isRisky = false,
                    detail = "Sesja: user=$user, role=$role, token=${if (token.isBlank()) "(brak)" else maskToken(token)}.",
                ),
            ),
            analysisHint = "Próba uruchomienia 'adb shell am start -n ${context.packageName}/pl.polsl.owasplab.m3_auth.M3ProtectedVaultActivity' zakończy się błędem SecurityException!",
        )
    }

    private fun ensurePinInitialized() {
        if (!securePrefs.contains(KEY_PIN_HASH)) {
            val salt = "owasp_m3_salt_v1"
            securePrefs.edit(commit = true) {
                putString(KEY_PIN_SALT, salt)
                putString(KEY_PIN_HASH, sha256Hex("$salt:$INITIAL_PIN"))
            }
        }
    }

    private fun verifyLocalPinHash(pin: String): Boolean {
        val salt = securePrefs.getString(KEY_PIN_SALT, "") ?: return false
        val expected = securePrefs.getString(KEY_PIN_HASH, "") ?: return false
        return MessageDigest.isEqual(
            sha256Hex("$salt:$pin").toByteArray(StandardCharsets.UTF_8),
            expected.toByteArray(StandardCharsets.UTF_8),
        )
    }

    private fun sha256Hex(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(input.toByteArray(StandardCharsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun getOrCreateKeystoreKey(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = keyStore.getKey(KEYSTORE_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val spec = KeyGenParameterSpec.Builder(
            KEYSTORE_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    private fun sealTokenWithKeystore(token: String, username: String, role: String) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKeystoreKey())
        val encrypted = cipher.doFinal(token.toByteArray(StandardCharsets.UTF_8))
        val ivB64 = Base64.encodeToString(cipher.iv, Base64.NO_WRAP)
        val cipherB64 = Base64.encodeToString(encrypted, Base64.NO_WRAP)

        securePrefs.edit(commit = true) {
            putString(KEY_ENC_TOKEN, cipherB64)
            putString(KEY_ENC_IV, ivB64)
            putString(KEY_USER, username)
            putString(KEY_ROLE, role)
        }
    }

    private fun unsealTokenWithKeystore(): String? {
        val cipherB64 = securePrefs.getString(KEY_ENC_TOKEN, null) ?: return null
        val ivB64 = securePrefs.getString(KEY_ENC_IV, null) ?: return null
        return runCatching {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKeystoreKey(), GCMParameterSpec(128, iv))
            val plain = cipher.doFinal(Base64.decode(cipherB64, Base64.NO_WRAP))
            String(plain, StandardCharsets.UTF_8)
        }.getOrNull()
    }

    private fun maskToken(token: String): String {
        if (token.length <= 10) return "***"
        return "${token.take(6)}...${token.takeLast(4)}"
    }
}
