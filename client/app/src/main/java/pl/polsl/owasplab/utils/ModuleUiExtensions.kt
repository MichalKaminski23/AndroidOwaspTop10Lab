package pl.polsl.owasplab.utils

import android.app.Activity
import android.content.Context
import android.graphics.drawable.GradientDrawable
import android.view.View
import android.view.inputmethod.InputMethodManager
import android.widget.TextView
import androidx.core.graphics.toColorInt
import androidx.core.view.ViewCompat
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import pl.polsl.owasplab.BuildConfig
import pl.polsl.owasplab.databinding.LayoutModuleHeaderBinding

@Suppress("KotlinConstantConditions")
fun TextView.bindVariantBadge() {
    val isVulnerable = BuildConfig.FLAVOR == "vulnerable"
    text = if (isVulnerable) "PODATNE" else "BEZPIECZNE"
    applyPillStyle(
        textColorHex = if (isVulnerable) "#B91C1C" else "#15803D",
        bgColorHex = if (isVulnerable) "#FEE2E2" else "#DCFCE7",
        strokeColorHex = if (isVulnerable) "#FECACA" else "#BBF7D0",
        cornerRadiusDp = 8f,
    )
}

fun TextView.applyPillStyle(
    textColorHex: String,
    bgColorHex: String,
    strokeColorHex: String? = null,
    cornerRadiusDp: Float = 8f,
) {
    val density = resources.displayMetrics.density
    setTextColor(textColorHex.toColorInt())
    background = GradientDrawable().apply {
        setColor(bgColorHex.toColorInt())
        cornerRadius = cornerRadiusDp * density
        if (strokeColorHex != null) {
            setStroke((1f * density).toInt().coerceAtLeast(1), strokeColorHex.toColorInt())
        }
    }
}

fun Activity.applyEdgeToEdgeInsets(headerView: View, contentView: View) {
    WindowCompat.getInsetsController(window, window.decorView).apply {
        isAppearanceLightStatusBars = true
        isAppearanceLightNavigationBars = true
        systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        hide(WindowInsetsCompat.Type.systemBars())
    }

    val headerTop = headerView.paddingTop
    val contentBottom = contentView.paddingBottom

    ViewCompat.setOnApplyWindowInsetsListener(headerView) { view, insets ->
        val bars =
            insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
        view.setPadding(
            view.paddingLeft,
            headerTop + bars.top,
            view.paddingRight,
            view.paddingBottom
        )
        insets
    }

    ViewCompat.setOnApplyWindowInsetsListener(contentView) { view, insets ->
        val bars =
            insets.getInsets(WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.ime())
        view.setPadding(
            view.paddingLeft,
            view.paddingTop,
            view.paddingRight,
            contentBottom + bars.bottom
        )
        insets
    }
}

fun Activity.setupModuleHeader(
    header: LayoutModuleHeaderBinding,
    title: String,
    subtitle: String,
    contentView: View? = null,
) {
    header.btnBack.setOnClickListener { finish() }
    header.tvHeaderTitle.text = title
    header.tvHeaderSubtitle.text = subtitle
    header.tvVariantBadge.bindVariantBadge()

    if (contentView != null) {
        applyEdgeToEdgeInsets(header.root, contentView)
    }
}

fun Activity.hideKeyboard() {
    val targetView = currentFocus ?: window.decorView
    val imm = getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
    imm?.hideSoftInputFromWindow(targetView.windowToken, 0)
    targetView.clearFocus()
}
