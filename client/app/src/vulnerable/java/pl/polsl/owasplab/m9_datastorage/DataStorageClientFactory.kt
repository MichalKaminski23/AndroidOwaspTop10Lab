package pl.polsl.owasplab.m9_datastorage

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import androidx.core.content.edit

// M9
object DataStorageClientFactory {
    fun create(context: Context): DataStorageClient =
        VulnerableDataStorageClient(context.applicationContext)
}

private class VulnerableDataStorageClient(private val context: Context) : DataStorageClient {
    private val prefsName = "user_credentials"
    private val secretFileName = "secret_note.txt"

    override suspend fun saveData(data: UserData): Unit = withContext(Dispatchers.IO) {
        val prefs = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
        prefs.edit(commit = true) {
            putString("username", data.username)
                .putString("token", data.token)
        }

        val file = File(context.filesDir, secretFileName)
        file.writeText(data.secretNote, Charsets.UTF_8)
    }

    override suspend fun readData(): UserData? = withContext(Dispatchers.IO) {
        val prefs = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
        val username = prefs.getString("username", null)
        val token = prefs.getString("token", null)

        val file = File(context.filesDir, secretFileName)
        val note = if (file.exists()) file.readText(Charsets.UTF_8) else ""

        if (username == null && token == null && !file.exists()) {
            null
        } else {
            UserData(username ?: "", token ?: "", note)
        }
    }

    override suspend fun clearData(): Unit = withContext(Dispatchers.IO) {
        val prefs = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
        prefs.edit(commit = true) { clear() }

        val file = File(context.filesDir, secretFileName)
        if (file.exists()) {
            file.delete()
        }
    }

    override suspend fun getStorageDump(): StorageDump = withContext(Dispatchers.IO) {
        val prefs = context.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
        val userEntriesCount = prefs.all.size
        val prefsFile = File(context.applicationInfo.dataDir, "shared_prefs/$prefsName.xml")
        val prefsContent = if (prefsFile.exists()) {
            val raw = prefsFile.readText(Charsets.UTF_8)
            if (userEntriesCount == 0) {
                """
                $raw

                [STATUS: CZYSTO - Liczba wpisów w SharedPreferences: 0]
                Plik XML jest pusty (<map />) - dane zostały wyczyszczone.
                """.trimIndent()
            } else {
                """
                $raw

                [STATUS: DANE ZAPISANE - Liczba wpisów jawnych: $userEntriesCount]
                PODATNOŚĆ M9: Wszystkie wartości są utrwalone w czystym tekście XML!
                """.trimIndent()
            }
        } else {
            "(Plik $prefsName.xml nie istnieje - brak zapisanych danych w SharedPreferences)"
        }

        val noteFile = File(context.filesDir, secretFileName)
        val noteContent = if (noteFile.exists()) {
            noteFile.readText(Charsets.UTF_8)
        } else {
            "(Plik $secretFileName nie istnieje - brak zapisanych danych w pliku)"
        }

        StorageDump(
            sharedPrefsFilePath = prefsFile.absolutePath,
            sharedPrefsRawContent = prefsContent,
            filesDirFilePath = noteFile.absolutePath,
            filesDirRawContent = noteContent
        )
    }
}
