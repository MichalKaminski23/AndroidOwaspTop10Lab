package pl.polsl.owasplab.utils

enum class CategoryStatus(val displayName: String, val colorHex: String, val bgHex: String) {
    READY("Gotowe", "#2E7D32", "#E8F5E9"),
    IN_PROGRESS("W trakcie", "#E65100", "#FFF3E0"),
    PLANNED("Planowane", "#757575", "#F5F5F5")
}

data class OwaspCategory(
    val code: String,
    val title: String,
    val description: String,
    val status: CategoryStatus,
    val destinationActivity: Class<*>? = null
)
