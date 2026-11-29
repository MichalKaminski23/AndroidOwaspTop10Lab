package pl.polsl.owasplab

import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.recyclerview.widget.LinearLayoutManager
import pl.polsl.owasplab.databinding.ActivityMainBinding
import pl.polsl.owasplab.m1_credentials.M1CredentialsActivity
import pl.polsl.owasplab.m2_supplychain.M2SupplyChainActivity
import pl.polsl.owasplab.m3_auth.M3AuthActivity
import pl.polsl.owasplab.m4_validation.M4ValidationActivity
import pl.polsl.owasplab.m5_communication.M5CommunicationActivity
import pl.polsl.owasplab.m9_datastorage.M9DataStorageActivity
import pl.polsl.owasplab.utils.CategoryStatus
import pl.polsl.owasplab.utils.OwaspCategory
import pl.polsl.owasplab.utils.OwaspCategoryAdapter
import pl.polsl.owasplab.utils.applyEdgeToEdgeInsets
import pl.polsl.owasplab.utils.bindVariantBadge

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        applyEdgeToEdgeInsets(binding.mainHeader, binding.rvCategories)
        binding.tvVariantBadge.bindVariantBadge()

        val categories = listOf(
            OwaspCategory(
                code = "M1",
                title = "Improper Credential Usage",
                description = "Twardo zakodowane klucze API i backdoory w APK vs dynamiczne tokeny i Keystore.",
                status = CategoryStatus.READY,
                destinationActivity = M1CredentialsActivity::class.java
            ),
            OwaspCategory(
                code = "M2",
                title = "Inadequate Supply Chain Security",
                description = "Skompromitowane SDK, niepodpisane aktualizacje OTA, integralność APK i SBOM.",
                status = CategoryStatus.READY,
                destinationActivity = M2SupplyChainActivity::class.java
            ),
            OwaspCategory(
                code = "M3",
                title = "Insecure Authentication/Authorization",
                description = "Lokalny PIN, brute-force, BOLA/IDOR oraz eskalacja uprawnień RBAC.",
                status = CategoryStatus.READY,
                destinationActivity = M3AuthActivity::class.java
            ),
            OwaspCategory(
                code = "M4",
                title = "Insufficient Input/Output Validation",
                description = "Brak walidacji danych wejściowych/wyjściowych (np. SQL Injection, WebView, Intent redirection).",
                status = CategoryStatus.READY,
                destinationActivity = M4ValidationActivity::class.java
            ),
            OwaspCategory(
                code = "M5",
                title = "Insecure Communication",
                description = "Nieszyfrowany ruch HTTP vs HTTPS, walidacja certyfikatów i SSL Pinning w OkHttp.",
                status = CategoryStatus.READY,
                destinationActivity = M5CommunicationActivity::class.java
            ),
            OwaspCategory(
                code = "M6",
                title = "Inadequate Privacy Controls",
                description = "Naruszenia prywatności użytkownika, nadmiarowe uprawnienia i wycieki danych PII.",
                status = CategoryStatus.PLANNED
            ),
            OwaspCategory(
                code = "M7",
                title = "Insufficient Binary Protections",
                description = "Brak zaciemniania kodu (R8/ProGuard), brak ochrony przed debugowaniem i dekompilacją.",
                status = CategoryStatus.PLANNED
            ),
            OwaspCategory(
                code = "M8",
                title = "Security Misconfiguration",
                description = "Błędne konfiguracje bezpieczeństwa (np. debugowalne manifesty, eksportowane komponenty).",
                status = CategoryStatus.PLANNED
            ),
            OwaspCategory(
                code = "M9",
                title = "Insecure Data Storage",
                description = "Niezabezpieczone przechowywanie danych w SharedPreferences i plikach vs EncryptedSharedPreferences.",
                status = CategoryStatus.READY,
                destinationActivity = M9DataStorageActivity::class.java
            ),
            OwaspCategory(
                code = "M10",
                title = "Insufficient Cryptography",
                description = "Użycie słabych algorytmów kryptograficznych, statycznych wektorów IV czy twardych kluczy.",
                status = CategoryStatus.PLANNED
            )
        )

        binding.rvCategories.layoutManager = LinearLayoutManager(this)
        binding.rvCategories.adapter = OwaspCategoryAdapter(categories) { category ->
            if (category.destinationActivity != null) {
                startActivity(Intent(this, category.destinationActivity))
            } else {
                Toast.makeText(
                    this,
                    "Moduł ${category.code} jest obecnie w przygotowaniu.",
                    Toast.LENGTH_SHORT
                ).show()
            }
        }
    }
}
