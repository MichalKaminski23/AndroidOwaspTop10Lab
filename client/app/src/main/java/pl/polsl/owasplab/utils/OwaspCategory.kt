package pl.polsl.owasplab.utils

enum class CategoryStatus(
    val displayName: String,
    val colorHex: String,
    val bgHex: String,
    val strokeHex: String,
) {
    READY("Gotowe", "#15803D", "#DCFCE7", "#BBF7D0"),
    IN_PROGRESS("W trakcie", "#C2410C", "#FFEDD5", "#FED7AA"),
    PLANNED("Planowane", "#64748B", "#F1F5F9", "#E2E8F0"),
}

data class OwaspCategory(
    val code: String,
    val title: String,
    val description: String,
    val status: CategoryStatus,
    val destinationActivity: Class<*>? = null,
)
