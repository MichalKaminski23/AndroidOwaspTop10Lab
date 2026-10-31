package pl.polsl.owasplab.m9_datastorage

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
    val filesDirFilePath: String,
    val filesDirRawContent: String
)

// M9
interface DataStorageClient {
    suspend fun saveData(data: UserData)
    suspend fun readData(): UserData?
    suspend fun clearData()
    suspend fun getStorageDump(): StorageDump
}
