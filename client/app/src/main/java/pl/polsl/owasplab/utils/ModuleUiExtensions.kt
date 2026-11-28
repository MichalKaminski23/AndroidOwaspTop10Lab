package pl.polsl.owasplab.utils

import android.app.Activity
import android.content.Context
import android.graphics.drawable.GradientDrawable
import android.view.inputmethod.InputMethodManager
import androidx.core.graphics.toColorInt
import pl.polsl.owasplab.BuildConfig
import pl.polsl.owasplab.databinding.LayoutModuleHeaderBinding

@Suppress("KotlinConstantConditions")
fun Activity.setupModuleHeader(
    header: LayoutModuleHeaderBinding,
    title: String,
    subtitle: String,
) {
    header.btnBack.setOnClickListener { finish() }
    header.tvHeaderTitle.text = title
    header.tvHeaderSubtitle.text = subtitle

    val isVulnerable = BuildConfig.FLAVOR == "vulnerable"
    header.tvVariantBadge.text = if (isVulnerable) "VULNERABLE" else "SECURE"
    header.tvVariantBadge.setTextColor(
        (if (isVulnerable) "#C62828" else "#2E7D32").toColorInt()
    )
    header.tvVariantBadge.background = GradientDrawable().apply {
        setColor((if (isVulnerable) "#FFEBEE" else "#E8F5E9").toColorInt())
        cornerRadius = 12f
    }
}

fun Activity.hideKeyboard() {
    val targetView = currentFocus ?: window.decorView
    val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
    imm?.hideSoftInputFromWindow(targetView.windowToken, 0)
    targetView.clearFocus()
}
