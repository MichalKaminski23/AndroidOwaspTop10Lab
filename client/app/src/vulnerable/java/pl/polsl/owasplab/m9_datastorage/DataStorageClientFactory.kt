package pl.polsl.owasplab.m9_datastorage

import android.content.Context
import androidx.core.content.edit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import pl.polsl.owasplab.utils.LabConsole
import java.io.File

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

        val prefsContent: String
        val prefsStatus: String
        val prefsNotice: String
        val prefsTone: LabConsole.StatusTone

        if (prefsFile.exists()) {
            prefsContent = prefsFile.readText(Charsets.UTF_8).trim()
            if (userEntriesCount == 0) {
                prefsStatus = "[STATUS: CZYSTO - Liczba wpisów w SharedPreferences: 0]"
                prefsNotice = "Plik XML jest pusty (<map />) – dane zostały wyczyszczone."
                prefsTone = LabConsole.StatusTone.SUCCESS
            } else {
                prefsStatus = "[STATUS: DANE ZAPISANE - Liczba wpisów jawnych: $userEntriesCount]"
                prefsNotice = "PODATNOŚĆ M9: Wszystkie wartości są utrwalone w czystym tekście XML!"
                prefsTone = LabConsole.StatusTone.DANGER
            }
        } else {
            prefsContent = "(Plik $prefsName.xml nie istnieje – brak zapisanych danych w SharedPreferences)"
            prefsStatus = "[STATUS: BRAK PLIKU]"
            prefsNotice = ""
            prefsTone = LabConsole.StatusTone.MUTED
        }

        val noteFile = File(context.filesDir, secretFileName)
        val noteContent = if (noteFile.exists()) {
            noteFile.readText(Charsets.UTF_8)
        } else {
            "(Plik $secretFileName nie istnieje – brak zapisanych danych w pliku)"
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
}
