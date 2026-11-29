package pl.polsl.owasplab.m9_datastorage

import pl.polsl.owasplab.utils.LabConsole

// M9
data class UserData(
    val username: String,
    val token: String,
    val secretNote: String
)

// M9
data class StorageDump(
    val sharedPrefsFilePath: String,
    val sharedPrefsRawContent: String,
    val sharedPrefsStatus: String = "",
    val sharedPrefsNotice: String = "",
    val sharedPrefsStatusTone: LabConsole.StatusTone = LabConsole.StatusTone.INFO,
    val filesDirFilePath: String,
    val filesDirRawContent: String
)

// M9
data class StorageAuditItem(
    val area: String,
    val finding: String,
    val statusLabel: String,
    val isRisky: Boolean,
    val detail: String,
)

// M9
data class StorageAuditReport(
    val summary: String,
    val isSecure: Boolean,
    val items: List<StorageAuditItem>,
    val analysisHint: String,
)

// M9
interface DataStorageClient {
    suspend fun saveData(data: UserData)
    suspend fun readData(): UserData?
    suspend fun clearData()
    suspend fun getStorageDump(): StorageDump
    suspend fun auditStorageSecurity(): StorageAuditReport
}
