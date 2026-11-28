package pl.polsl.owasplab.m5_communication

import android.content.Context
import okhttp3.OkHttpClient
import pl.polsl.owasplab.BuildConfig

// M5
object NetworkClientFactory {
    fun create(context: Context): NetworkClient = VulnerableNetworkClient()
}

private class VulnerableNetworkClient : BaseOkHttpNetworkClient(BuildConfig.BASE_URL) {
    private val client = OkHttpClient.Builder().build()

    override fun activeClient(): OkHttpClient = client
}
