package pl.polsl.owasplab.m5_communication

// M5
interface NetworkClient {
    suspend fun pingBackend(): String
    suspend fun testLogin(user: String, pass: String): String
}
