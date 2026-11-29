package pl.polsl.owasplab.m4_validation

import android.annotation.SuppressLint
import android.os.Bundle
import android.util.Log
import android.webkit.JavascriptInterface
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.appcompat.app.AppCompatActivity
import pl.polsl.owasplab.databinding.ActivityM4WebviewBinding
import pl.polsl.owasplab.utils.LabConsole
import pl.polsl.owasplab.utils.setupModuleHeader

// M4
class M4WebViewActivity : AppCompatActivity() {

    companion object {
        const val EXTRA_USER_INPUT = "extra_user_input"
        private const val TAG = "OWASP_M4"
    }

    private lateinit var binding: ActivityM4WebviewBinding
    private lateinit var console: LabConsole
    private val validationClient by lazy { ValidationClientFactory.create(this) }

    @SuppressLint("SetJavaScriptEnabled", "JavascriptInterface", "AddJavascriptInterface")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityM4WebviewBinding.inflate(layoutInflater)
        setContentView(binding.root)

        setupModuleHeader(
            header = binding.header,
            title = "M4: Podgląd WebView (XSS / Bridge)",
            subtitle = "Porównanie surowego renderowania HTML + JS Bridge vs kodowanie wyjścia.",
            contentView = binding.contentContainer,
        )

        console = LabConsole(this, binding.consoleCard)
        val rawInput = intent.getStringExtra(EXTRA_USER_INPUT)
            ?: "<img src=x onerror=\"AndroidBridge.reportLeak('XSS: '+AndroidBridge.getAppSecret())\">"

        val config = validationClient.buildWebViewConfig(rawInput)

        binding.webView.settings.apply {
            javaScriptEnabled = config.javaScriptEnabled
            allowFileAccess = config.allowFileAccess
            allowContentAccess = false
            @Suppress("DEPRECATION")
            allowFileAccessFromFileURLs = false
            @Suppress("DEPRECATION")
            allowUniversalAccessFromFileURLs = false
        }

        binding.webView.webViewClient = object : WebViewClient() {
            override fun shouldOverrideUrlLoading(
                view: WebView?,
                request: WebResourceRequest?,
            ): Boolean {
                val url = request?.url?.toString().orEmpty()
                val allowed = validationClient.isUrlAllowedInWebView(url)
                if (!allowed) {
                    console.warning(
                        title = "Zablokowano nawigację w WebView",
                        body = "Niedozwolony schemat lub domena docelowa: $url",
                        badgeText = "URL BLOCKED",
                    )
                }
                return !allowed
            }
        }

        if (config.exposeJsBridge) {
            binding.webView.addJavascriptInterface(
                VulnerableJsBridge(config.bridgeSecret ?: "M4_WEBVIEW_SECRET"),
                "AndroidBridge",
            )
        }

        val baseUrl = if (config.exposeJsBridge) "https://lab.local/" else null
        binding.webView.loadDataWithBaseURL(baseUrl, config.renderedHtml, "text/html", "UTF-8", null)

        renderInitialReport(rawInput, config)
    }

    private fun renderInitialReport(
        rawInput: String,
        config: WebViewConfig,
        leakedByJs: String? = null,
    ) {
        val state = if (config.exposeJsBridge || config.javaScriptEnabled || leakedByJs != null) {
            LabConsole.State.WARNING
        } else {
            LabConsole.State.SUCCESS
        }
        val badge = when {
            leakedByJs != null -> "XSS + JS BRIDGE!"
            config.javaScriptEnabled -> "JS WŁĄCZONE (PODATNE)"
            else -> "XSS ZABLOKOWANY"
        }

        console.render(state, badgeText = badge) {
            heading(
                text = if (leakedByJs != null) {
                    "Wykonano wstrzyknięty JavaScript i wykradziono sekret!"
                } else if (config.javaScriptEnabled) {
                    "Niebezpieczna konfiguracja WebView (brak kodowania wyjścia)"
                } else {
                    "Bezpieczny WebView — XSS zneutralizowany"
                },
                colorHex = if (state == LabConsole.State.SUCCESS) "#56D364" else "#E3B341",
            )
            spacer()
            field("javaScriptEnabled", config.javaScriptEnabled.toString())
            field("allowFileAccess", config.allowFileAccess.toString())
            field("@JavascriptInterface", config.exposeJsBridge.toString())
            field("TextUtils.htmlEncode", config.htmlEncodedInput.toString())
            if (leakedByJs != null) {
                spacer()
                status(
                    text = "WYCIEK PRZEZ ANDROIDBRIDGE: $leakedByJs",
                    tone = LabConsole.StatusTone.DANGER,
                )
            } else {
                spacer()
                status(
                    text = config.securityAssessment,
                    tone = if (state == LabConsole.State.SUCCESS) LabConsole.StatusTone.SUCCESS else LabConsole.StatusTone.DANGER,
                )
            }
            section("Surowe wejście użytkownika")
            code(rawInput)
            section("HTML załadowany do WebView")
            code(config.renderedHtml)
        }
    }

    private inner class VulnerableJsBridge(private val secret: String) {
        @JavascriptInterface
        fun getAppSecret(): String {
            Log.d(TAG, "AndroidBridge.getAppSecret() wywołane z poziomu JS!")
            return secret
        }

        @JavascriptInterface
        fun reportLeak(leakedData: String) {
            Log.d(TAG, "AndroidBridge.reportLeak(): $leakedData")
            runOnUiThread {
                val rawInput = intent.getStringExtra(EXTRA_USER_INPUT).orEmpty()
                val config = validationClient.buildWebViewConfig(rawInput)
                renderInitialReport(rawInput, config, leakedByJs = leakedData)
            }
        }
    }
}
