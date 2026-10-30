package pl.polsl.owasplab

interface NetworkClient {
    suspend fun pingBackend(): String
    suspend fun testLogin(user: String, pass: String): String
}