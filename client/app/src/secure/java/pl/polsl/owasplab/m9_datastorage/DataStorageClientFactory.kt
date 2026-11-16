@file:Suppress("DEPRECATION")

package pl.polsl.owasplab.m9_datastorage

import android.content.Context
import android.content.SharedPreferences
import androidx.core.content.edit
import androidx.security.crypto.EncryptedFile
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

// M9
object DataStorageClientFactory {
    fun create(context: Context): DataStorageClient =
        SecureDataStorageClient(context.applicationContext)
}

@Suppress("DEPRECATION")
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
        val prefsContent = if (prefsFile.exists()) {
            val raw = prefsFile.readText(Charsets.UTF_8)
            if (userEntriesCount == 0) {
                """
                $raw

                [STATUS: CZYSTO - Liczba kluczy użytkownika: 0]
                Informacja: Wszystkie dane użytkownika (login, token) zostały usunięte!
                Widoczne powyżej wpisy '__keyset__' to wyłącznie wewnętrzne metadane biblioteki Google Tink,
                niezbędne do dalszego działania szyfratora w Androidzie.
                """.trimIndent()
            } else {
                """
                $raw

                [STATUS: DANE ZAPISANE - Liczba zaszyfrowanych kluczy użytkownika: $userEntriesCount]
                Klucze są zaszyfrowane algorytmem AES-256-SIV, a wartości AES-256-GCM (brak jawnego tekstu).
                """.trimIndent()
            }
        } else {
            "(Plik $prefsName.xml nie istnieje - brak zapisanych danych w EncryptedSharedPreferences)"
        }

        val noteFile = File(context.filesDir, secretFileName)
        val noteContent = if (noteFile.exists()) {
            val bytes = noteFile.readBytes()
            val hex = bytes.take(64).joinToString("") { "%02x".format(it) }
            val suffix = if (bytes.size > 64) " ... (${bytes.size} bajtów łącznie)" else ""
            "[Zaszyfrowany plik binarny AES-256-GCM, rozmiar: ${bytes.size} bajtów]\nHex: $hex$suffix\n\n(Brak czytelnego tekstu jawnego na dysku!)"
        } else {
            "(Plik $secretFileName nie istnieje - brak zapisanych danych w zaszyfrowanym pliku)"
        }

        StorageDump(
            sharedPrefsFilePath = prefsFile.absolutePath,
            sharedPrefsRawContent = prefsContent,
            filesDirFilePath = noteFile.absolutePath,
            filesDirRawContent = noteContent
        )
    }
}
