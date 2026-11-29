package pl.polsl.owasplab.m5_communication

import android.content.Context
import okhttp3.OkHttpClient
import pl.polsl.owasplab.BuildConfig
import pl.polsl.owasplab.utils.SecureOkHttpProvider

// M5
object NetworkClientFactory {
    fun create(context: Context): NetworkClient = SecureNetworkClient(context.applicationContext)
}

private class SecureNetworkClient(
    private val context: Context,
) : BaseOkHttpNetworkClient(BuildConfig.BASE_URL) {

    override val supportsPinningControl: Boolean = BuildConfig.DEBUG
    override var isPinningEnabled: Boolean = true

    private val pinnedClient: OkHttpClient by lazy {
        SecureOkHttpProvider.createPinnedClient(context)
    }
    private val burpInspectionClient: OkHttpClient by lazy { OkHttpClient.Builder().build() }

    override fun activeClient(): OkHttpClient =
        if (isPinningEnabled) pinnedClient else burpInspectionClient
}
