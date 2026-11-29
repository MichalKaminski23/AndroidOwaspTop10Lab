@file:Suppress("DEPRECATION")

package pl.polsl.owasplab.m9_datastorage

import android.content.Context
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import androidx.core.content.edit
import androidx.security.crypto.EncryptedFile
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import pl.polsl.owasplab.utils.LabConsole
import java.io.File
import java.security.KeyStore

// M9
object DataStorageClientFactory {
    fun create(context: Context): DataStorageClient =
        SecureDataStorageClient(context.applicationContext)
}

private class SecureDataStorageClient(private val context: Context) : DataStorageClient {
    private val prefsName = "user_credentials_secure"
    private val secretFileName = "secret_note_secure.bin"

    private val masterKey: MasterKey by lazy {
        MasterKey.Builder(context)
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build()
    }

    private val securePrefs: SharedPreferences by lazy {
        EncryptedSharedPreferences.create(
            context,
            prefsName,
            masterKey,
            EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
            EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
        )
    }

    override suspend fun saveData(data: UserData): Unit = withContext(Dispatchers.IO) {
        securePrefs.edit(commit = true) {
            putString("username", data.username)
                .putString("token", data.token)
        }

        val file = File(context.filesDir, secretFileName)
        if (file.exists()) {
            file.delete()
        }

        val encryptedFile = EncryptedFile.Builder(
            context,
            file,
            masterKey,
            EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB
        ).build()

        encryptedFile.openFileOutput().use { outputStream ->
            outputStream.write(data.secretNote.toByteArray(Charsets.UTF_8))
        }
    }

    override suspend fun readData(): UserData? = withContext(Dispatchers.IO) {
        val username = securePrefs.getString("username", null)
        val token = securePrefs.getString("token", null)

        val file = File(context.filesDir, secretFileName)
        val note = if (file.exists()) {
            try {
                val encryptedFile = EncryptedFile.Builder(
                    context,
                    file,
                    masterKey,
                    EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB
                ).build()

                encryptedFile.openFileInput().use { inputStream ->
                    inputStream.bufferedReader(Charsets.UTF_8).readText()
                }
            } catch (e: Exception) {
                "(Błąd odczytu EncryptedFile: ${e.message})"
            }
        } else {
            ""
        }

        if (username == null && token == null && !file.exists()) {
            null
        } else {
            UserData(username ?: "", token ?: "", note)
        }
    }

    override suspend fun clearData(): Unit = withContext(Dispatchers.IO) {
        securePrefs.edit(commit = true) { clear() }

        val file = File(context.filesDir, secretFileName)
        if (file.exists()) {
            file.delete()
        }
    }

    override suspend fun getStorageDump(): StorageDump = withContext(Dispatchers.IO) {
        val prefsFile = File(context.applicationInfo.dataDir, "shared_prefs/$prefsName.xml")
        val userEntriesCount = securePrefs.all.size

        val prefsContent: String
        val prefsStatus: String
        val prefsNotice: String
        val prefsTone: LabConsole.StatusTone

        if (prefsFile.exists()) {
            prefsContent = prefsFile.readText(Charsets.UTF_8).trim()
            if (userEntriesCount == 0) {
                prefsStatus = "[STATUS: CZYSTO - Liczba kluczy użytkownika: 0]"
                prefsNotice = "Wszystkie dane użytkownika (login, token) zostały usunięte. Widoczne powyżej wpisy '__keyset__' to wewnętrzne metadane biblioteki Google Tink."
                prefsTone = LabConsole.StatusTone.SUCCESS
            } else {
                prefsStatus = "[STATUS: DANE ZASZYFROWANE - Klucze użytkownika: $userEntriesCount]"
                prefsNotice = "Klucze zaszyfrowano algorytmem AES-256-SIV, a wartości AES-256-GCM (brak jawnego tekstu)."
                prefsTone = LabConsole.StatusTone.SUCCESS
            }
        } else {
            prefsContent = "(Plik $prefsName.xml nie istnieje – brak zapisanych danych w EncryptedSharedPreferences)"
            prefsStatus = "[STATUS: BRAK PLIKU]"
            prefsNotice = ""
            prefsTone = LabConsole.StatusTone.MUTED
        }

        val noteFile = File(context.filesDir, secretFileName)
        val noteContent = if (noteFile.exists()) {
            val bytes = noteFile.readBytes()
            val hex = bytes.take(64).joinToString("") { "%02x".format(it) }
            val suffix = if (bytes.size > 64) " ... (${bytes.size} B łącznie)" else ""
            "[Zaszyfrowany plik binarny AES-256-GCM, rozmiar: ${bytes.size} bajtów]\nHex: $hex$suffix\n(Brak czytelnego tekstu jawnego na dysku)"
        } else {
            "(Plik $secretFileName nie istnieje – brak zapisanych danych w zaszyfrowanym pliku)"
        }

        StorageDump(
            sharedPrefsFilePath = prefsFile.absolutePath,
            sharedPrefsRawContent = prefsContent,
            sharedPrefsStatus = prefsStatus,
            sharedPrefsNotice = prefsNotice,
            sharedPrefsStatusTone = prefsTone,
            filesDirFilePath = noteFile.absolutePath,
            filesDirRawContent = noteContent
        )
    }

    override suspend fun auditStorageSecurity(): StorageAuditReport = withContext(Dispatchers.IO) {
        val allowBackupEnabled =
            (context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
        val prefsFile = File(context.applicationInfo.dataDir, "shared_prefs/$prefsName.xml")
        val noteFile = File(context.filesDir, secretFileName)
        val userKeysCount = if (prefsFile.exists()) securePrefs.all.size else 0

        val keystoreAliasExists = runCatching {
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                .containsAlias(MasterKey.DEFAULT_MASTER_KEY_ALIAS)
        }.getOrDefault(false)

        val items = listOf(
            StorageAuditItem(
                area = "Kopie zapasowe (android:allowBackup)",
                finding = "FLAG_ALLOW_BACKUP=$allowBackupEnabled (${context.packageName})",
                statusLabel = if (allowBackupEnabled) "ALLOWBACKUP=TRUE" else "BEZPIECZNE (ALLOWBACKUP=FALSE)",
                isRisky = allowBackupEnabled,
                detail = "Manifest blokuje kopie zapasowe (allowBackup=\"false\"). Nawet wywołanie debugowe w adb backup nie dostarcza kluczy sprzętowych z Keystore.",
            ),
            StorageAuditItem(
                area = "Magazyn EncryptedSharedPreferences",
                finding = "$prefsName.xml (istnieje=${prefsFile.exists()}, klucze_użytkownika=$userKeysCount)",
                statusLabel = "BEZPIECZNE (AES-256-SIV / AES-256-GCM)",
                isRisky = false,
                detail = "Nazwy kluczy szyfrowane są deterministycznie algorytmem AES-256-SIV, a wartości przez AES-256-GCM (Google Tink).",
            ),
            StorageAuditItem(
                area = "Plik EncryptedFile (filesDir)",
                finding = "$secretFileName (istnieje=${noteFile.exists()}, rozmiar=${if (noteFile.exists()) noteFile.length() else 0} B)",
                statusLabel = "BEZPIECZNE (AES256_GCM_HKDF_4KB)",
                isRisky = false,
                detail = "Strumieniowe szyfrowanie blokowe chroni poufność i integralność (GMAC) pliku notatki na partycji /data.",
            ),
            StorageAuditItem(
                area = "Zarządzanie kluczami (Android Keystore)",
                finding = "MasterKey AES256_GCM (alias=${MasterKey.DEFAULT_MASTER_KEY_ALIAS}, w_keystore=$keystoreAliasExists)",
                statusLabel = "BEZPIECZNE (TEE / STRONGBOX)",
                isRisky = false,
                detail = "Klucz główny znajduje się w sprzętowym module bezpieczeństwa Android Keystore i nie opuszcza urządzenia przy ekstrakcji plików.",
            ),
        )

        StorageAuditReport(
            summary = "Konfiguracja M9 bezpieczna: wszystkie dane lokalne są szyfrowane kluczami Android Keystore, a kopie zapasowe zablokowane.",
            isSecure = !allowBackupEnabled,
            items = items,
            analysisHint = "Zapisz dane ('1. Zapisz'), sprawdź zaszyfrowaną postać ('3. Zbadaj pliki') i zweryfikuj wynik 'python M09_backup_extractor.py secure'.",
        )
    }
}
