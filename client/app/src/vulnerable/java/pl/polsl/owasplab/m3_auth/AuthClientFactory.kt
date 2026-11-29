package pl.polsl.owasplab.m3_auth

import android.content.Context
import android.util.Log
import androidx.core.content.edit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import pl.polsl.owasplab.BuildConfig

// M3
object AuthClientFactory {
    fun create(context: Context): AuthClient =
        VulnerableAuthClient(context.applicationContext)
}

// M3: podatności mobilne + API (lokalny PIN, bypass eksportowanej aktywności, flagi SharedPreferences, BOLA/IDOR, EoP)
private class VulnerableAuthClient(
    private val context: Context,
) : AuthClient {

    companion object {
        private const val TAG = "OWASP_M3"
        private const val PREFS_NAME = "m3_vuln_auth_prefs"
        private const val KEY_LOGGED_IN = "is_logged_in"
        private const val KEY_TOKEN = "session_token"
        private const val KEY_USER = "session_user"
        private const val KEY_ROLE = "session_role"
        private const val HARDCODED_LOCAL_PIN = "1234"
    }

    private val client = OkHttpClient.Builder().build()
    private val baseUrl = BuildConfig.BASE_URL
    private val prefs by lazy {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    }

    override suspend fun loginWithPin(
        username: String,
        password: String,
        pin: String,
    ): AuthLoginResult = withContext(Dispatchers.IO) {
        // Podatność M3: lokalna walidacja PIN oparta wyłącznie o prosty warunek w kodzie bez Keystore i limitu prób
        Log.d(TAG, "Próba logowania M3: user=$username pin=$pin expectedPin=$HARDCODED_LOCAL_PIN")

        if (pin != HARDCODED_LOCAL_PIN) {
            return@withContext AuthLoginResult(
                success = false,
                httpCode = null,
                methodLabel = "Lokalna weryfikacja PIN (podatna na analizę statyczną)",
                username = username,
                role = "nieznana",
                tokenPreview = "",
                localPinCheckSummary = "PIN sprawdzony lokalnie w pamięci (if pin == \"$HARDCODED_LOCAL_PIN\") – brak limitu prób i brak powiązania z Android Keystore.",
                message = "Błędny lokalny PIN (oczekiwano $HARDCODED_LOCAL_PIN – wartość widoczna w JADX i łatwa do ominięcia!).",
                isWeakFlow = true,
            )
        }

        val payload = JSONObject().apply {
            put("username", username)
            put("password", password)
        }.toString()

        val request = Request.Builder()
            .url("$baseUrl/api/m3/unsecure/auth/login")
            .post(payload.toRequestBody("application/json".toMediaType()))
            .build()

        client.newCall(request).execute().use { response ->
            val body = response.body.string()
            val json = runCatching { JSONObject(body) }.getOrNull() ?: JSONObject()
            if (response.isSuccessful) {
                val token = json.optString("token", "")
                val role = json.optString("role", "user")
                // Podatność M3: jawny zapis flagi is_logged_in, tokenu i roli w zwykłych SharedPreferences
                prefs.edit(commit = true) {
                    putBoolean(KEY_LOGGED_IN, true)
                    putString(KEY_TOKEN, token)
                    putString(KEY_USER, username)
                    putString(KEY_ROLE, role)
                }
                Log.d(TAG, "Zalogowano M3: user=$username role=$role token=$token")
                AuthLoginResult(
                    success = true,
                    httpCode = response.code,
                    methodLabel = "POST /api/m3/unsecure/auth/login (HTTP + słaby token)",
                    username = username,
                    role = role,
                    tokenPreview = token,
                    localPinCheckSummary = "PIN '$pin' sprawdzony wyłącznie warunkiem po stronie klienta; zapisano is_logged_in=true w SharedPreferences.",
                    message = body,
                    isWeakFlow = true,
                )
            } else {
                AuthLoginResult(
                    success = false,
                    httpCode = response.code,
                    methodLabel = "POST /api/m3/unsecure/auth/login (brak limitu brute-force)",
                    username = username,
                    role = "brak",
                    tokenPreview = "",
                    localPinCheckSummary = "PIN lokalny przeszedł, ale serwer odrzucił poświadczenia (brak limitu prób na serwerze!).",
                    message = body,
                    isWeakFlow = true,
                )
            }
        }
    }

    override suspend fun accessDocument(docId: Int): DocumentAccessResult =
        withContext(Dispatchers.IO) {
            val token = prefs.getString(KEY_TOKEN, "").orEmpty()
            val user = prefs.getString(KEY_USER, "(niezalogowany)").orEmpty()
            val role = prefs.getString(KEY_ROLE, "brak").orEmpty()

            val requestBuilder = Request.Builder()
                .url("$baseUrl/api/m3/unsecure/documents/$docId")

            if (token.isNotBlank()) {
                requestBuilder.addHeader("Authorization", "Bearer $token")
            }

            client.newCall(requestBuilder.build()).execute().use { response ->
                val body = response.body.string()
                val assessment = if (response.isSuccessful) {
                    "PODATNOŚĆ BOLA / IDOR: Zalogowany jako '$user' (rola '$role') odczytał dokument #$docId bez sprawdzenia jego właściciela po stronie serwera!"
                } else {
                    "Zaloguj się najpierw przyciskiem '1. Zaloguj + PIN', aby uzyskać token i przetestować odczyt cudzego dokumentu #$docId."
                }
                val curl = if (token.isNotBlank()) {
                    "curl.exe -s $baseUrl/api/m3/unsecure/documents/$docId -H \"Authorization: Bearer $token\""
                } else {
                    null
                }
                DocumentAccessResult(
                    httpCode = response.code,
                    isSuccessful = response.isSuccessful,
                    docId = docId,
                    usedAccount = "$user (rola: $role)",
                    body = body,
                    assessment = assessment,
                    replayCurlCommand = curl,
                )
            }
        }

    override suspend fun executeAdminAction(action: String): AdminActionResult =
        withContext(Dispatchers.IO) {
            val token = prefs.getString(KEY_TOKEN, "").orEmpty()
            val user = prefs.getString(KEY_USER, "(niezalogowany)").orEmpty()
            val role = prefs.getString(KEY_ROLE, "brak").orEmpty()
            val payload = JSONObject().apply { put("action", action) }.toString()

            // Podatność M3: klient podstawia X-User-Role: admin, a serwer bezkrytycznie ufa nagłówkowi
            val spoofedRoleHeader = "admin"
            val requestBuilder = Request.Builder()
                .url("$baseUrl/api/m3/unsecure/admin-action")
                .addHeader("X-User-Role", spoofedRoleHeader)
                .post(payload.toRequestBody("application/json".toMediaType()))

            if (token.isNotBlank()) {
                requestBuilder.addHeader("Authorization", "Bearer $token")
            }

            client.newCall(requestBuilder.build()).execute().use { response ->
                val body = response.body.string()
                val assessment = if (response.isSuccessful) {
                    "ESKALACJA UPRAWNIEŃ (EoP): Zwykły użytkownik '$user' (rola '$role') wykonał akcję administratora dzięki sfałszowanemu nagłówkowi X-User-Role: admin!"
                } else {
                    "Najpierw zaloguj się jako zwykły użytkownik (np. janek / janek123), aby zademonstrować eskalację uprawnień."
                }
                val curl = if (token.isNotBlank()) {
                    "curl.exe -s -X POST $baseUrl/api/m3/unsecure/admin-action -H \"Authorization: Bearer $token\" -H \"X-User-Role: admin\" -H \"Content-Type: application/json\" -d '{\"action\":\"$action\"}'"
                } else {
                    null
                }
                AdminActionResult(
                    httpCode = response.code,
                    isSuccessful = response.isSuccessful,
                    usedAccount = "$user (rzeczywista rola: $role)",
                    sentRoleHeader = spoofedRoleHeader,
                    body = body,
                    assessment = assessment,
                    replayCurlCommand = curl,
                )
            }
        }

    override suspend fun canOpenVaultFromUi(): VaultAccessResult = withContext(Dispatchers.IO) {
        val isLoggedIn = prefs.getBoolean(KEY_LOGGED_IN, false)
        val user = prefs.getString(KEY_USER, "(brak sesji)").orEmpty()
        val role = prefs.getString(KEY_ROLE, "brak").orEmpty()
        val adbCmd =
            "adb shell am start -n ${context.packageName}/pl.polsl.owasplab.m3_auth.M3ProtectedVaultActivity"

        if (isLoggedIn) {
            VaultAccessResult(
                accessGranted = true,
                isBypassed = false,
                isManifestExported = true,
                authStateLabel = "Lokalna flaga is_logged_in=true (SharedPreferences)",
                activeUser = user,
                activeRole = role,
                secretPayload = "Otwarto z ekranu głównego M3 (na podstawie lokalnej flagi w XML).",
                assessment = "Nawet po zamknięciu dostępu w UI, M3ProtectedVaultActivity ma android:exported=\"true\" i można ją uruchomić z pominięciem logowania!",
                adbBypassCommand = adbCmd,
            )
        } else {
            VaultAccessResult(
                accessGranted = false,
                isBypassed = false,
                isManifestExported = true,
                authStateLabel = "Lokalna flaga is_logged_in=false",
                activeUser = "(niezalogowany)",
                activeRole = "brak",
                secretPayload = "",
                assessment = "Ekran logowania blokuje przejście z przycisku, ALE docelowa aktywność M3ProtectedVaultActivity ma android:exported=\"true\" i nie sprawdza sesji w onCreate()! Uruchom ją bezpośrednio z ADB, aby ominąć logowanie:",
                adbBypassCommand = adbCmd,
            )
        }
    }

    override suspend fun inspectVaultAccess(launchedExternally: Boolean): VaultAccessResult =
        withContext(Dispatchers.IO) {
            // Podatność M3 (pure mobile): M3ProtectedVaultActivity nie weryfikuje kryptograficznie sesji w onCreate()!
            // Dodatkowo ufa lokalnym flagom is_logged_in i session_role z jawnego pliku SharedPreferences.
            val isLoggedIn = prefs.getBoolean(KEY_LOGGED_IN, false)
            val user = prefs.getString(KEY_USER, "(niezalogowany - BYPASS!)").orEmpty()
            val role = prefs.getString(KEY_ROLE, "brak (ominięto logowanie)").orEmpty()
            val adbCmd =
                "adb shell am start -n ${context.packageName}/pl.polsl.owasplab.m3_auth.M3ProtectedVaultActivity"

            val bypassed = !isLoggedIn
            val stateLabel = when {
                bypassed -> "OMINIĘTO LOGOWANIE (is_logged_in=false, brak kontroli w onCreate)"
                launchedExternally -> "Uruchomiono z zewnątrz (exported=true, aktywna sesja XML)"
                else -> "Otwarto na podstawie nieszyfrowanej flagi is_logged_in=true"
            }

            VaultAccessResult(
                accessGranted = true,
                isBypassed = bypassed,
                isManifestExported = true,
                authStateLabel = stateLabel,
                activeUser = user,
                activeRole = role,
                secretPayload = "{\n  \"vault_status\": \"UNLOCKED_WITHOUT_CRYPTO_PROOF\",\n  \"internal_api_panel\": \"https://intranet.owasp.local/admin\",\n  \"local_prefs_file\": \"${PREFS_NAME}.xml\",\n  \"trusted_local_role\": \"$role\"\n}",
                assessment = if (bypassed) {
                    "KRYTYCZNY BYPASS UWIERZYTELNIANIA (M3): Chroniony ekran otworzył się mimo braku aktywnej sesji! Ekspozycja android:exported=\"true\" oraz brak walidacji w onCreate() pozwalają ominąć ekran logowania z poziomu ADB lub innej aplikacji."
                } else {
                    "PODATNA KONTROLA LOKALNA: Ekran ufa jawnej fladze is_logged_in i polu session_role w pliku ${PREFS_NAME}.xml, które można zmodyfikować lokalnie bez wiedzy serwera."
                },
                adbBypassCommand = adbCmd,
            )
        }

    override suspend fun auditAuthSecurity(): AuthAuditReport = withContext(Dispatchers.IO) {
        val isLoggedIn = prefs.getBoolean(KEY_LOGGED_IN, false)
        val token = prefs.getString(KEY_TOKEN, "").orEmpty()
        val user = prefs.getString(KEY_USER, "brak").orEmpty()
        val role = prefs.getString(KEY_ROLE, "brak").orEmpty()

        AuthAuditReport(
            summary = "Wykryto 5 błędów M3 (zarówno po stronie Androida, jak i komunikacji z API)!",
            isSecure = false,
            items = listOf(
                AuthAuditItem(
                    area = "Bypass uwierzytelniania (Android Component)",
                    finding = "M3ProtectedVaultActivity ma android:exported=\"true\" i brak kontroli sesji w onCreate()",
                    statusLabel = "BYPASS PRZEZ ADB / INTENT",
                    isRisky = true,
                    detail = "Każda aplikacja lub ADB może uruchomić chroniony ekran bezpośrednio bez logowania.",
                ),
                AuthAuditItem(
                    area = "Lokalne uwierzytelnianie PIN & SharedPreferences",
                    finding = "Warunek if (pin == \"$HARDCODED_LOCAL_PIN\") + jawne flagi w $PREFS_NAME.xml",
                    statusLabel = "PODATNE (Tampering / JADX)",
                    isRisky = true,
                    detail = "Stan sesji (is_logged_in=$isLoggedIn, role=$role) zapisany otwartym tekstem bez Android Keystore.",
                ),
                AuthAuditItem(
                    area = "Ochrona przed Brute-Force",
                    finding = "/api/m3/unsecure/auth/login bez rate-limitingu",
                    statusLabel = "BRAK LIMITU PRÓB",
                    isRisky = true,
                    detail = "Atakujący może wykonywać nieograniczoną liczbę prób zgadywania haseł i PIN-u.",
                ),
                AuthAuditItem(
                    area = "Autoryzacja obiektów (BOLA / IDOR)",
                    finding = "/api/m3/unsecure/documents/{id} nie sprawdza owner",
                    statusLabel = "PODATNE NA IDOR",
                    isRisky = true,
                    detail = "Użytkownik 'janek' odczytuje poufny dokument #101 należący do konta 'admin'.",
                ),
                AuthAuditItem(
                    area = "Autoryzacja funkcji (EoP / RBAC)",
                    finding = "Serwer ufa nagłówkowi X-User-Role: admin",
                    statusLabel = "ESKALACJA UPRAWNIEŃ",
                    isRisky = true,
                    detail = "Aktywna sesja: user=$user, role=$role, token=${token.ifBlank { "(brak)" }}.",
                ),
            ),
            analysisHint = "Sprawdź Logcat (tag OWASP_M3), zdekoduj PIN w JADX-GUI albo wywołaj 'adb shell am start -n ${context.packageName}/pl.polsl.owasplab.m3_auth.M3ProtectedVaultActivity' bez logowania!",
        )
    }
}
