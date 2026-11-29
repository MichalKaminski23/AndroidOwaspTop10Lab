# M02: Inadequate Supply Chain Security (Niewystarczające Bezpieczeństwo Łańcucha Dostaw)

Dokumentacja laboratoryjna i opracowanie badawcze na potrzeby pracy magisterskiej.

---

## 1. Wprowadzenie teoretyczne i klasyfikacja OWASP

### 1.1. Definicja i ramy OWASP Mobile Top 10
Kategoria **M2: Inadequate Supply Chain Security** (według klasyfikacji **OWASP Mobile Top 10 2024**) dotyczy zagrożeń wynikających z zaufania pokładanego w zewnętrznych komponentach kodu, bibliotekach SDK, repozytoriach artefaktów, potokach budowania CI/CD oraz mechanizmach dynamicznych aktualizacji aplikacji. W nowoczesnym rozwoju aplikacji Android zdecydowana większość kodu wykonywalnego w pliku APK pochodzi ze źródeł trzecich (biblioteki Open Source, zamknięte SDK analityczne i reklamowe, zależności przechodnie Maven/Gradle).

W standardzie **OWASP MASVS** wymagania powiązane z bezpieczeństwem łańcucha dostaw obejmują m.in.:
- **MASVS-CODE-3:** Wszystkie biblioteki zewnętrzne, SDK i zależności są na bieżąco aktualizowane, pochodzą z zaufanych i zweryfikowanych źródeł (weryfikacja podpisów i sum kontrolnych), a aplikacja nie pobiera ani nie ładuje dynamicznie niezweryfikowanego kodu ze źródeł zdalnych (`DexClassLoader`, *Dynamic Code Loading*).
- **MASVS-CODE-1:** Aplikacja jest podpisywana bezpiecznym schematem (**APK Signature Scheme v2/v3**) z zachowaniem ścisłej separacji kluczy deweloperskich (`debug`) i produkcyjnych (`release`).
- **MASVS-RESILIENCE-1 / MASVS-RESILIENCE-2:** Aplikacja wykrywa modyfikacje swojej integralności (*APK Repackaging*) i uruchamianie w środowisku niezweryfikowanym.

### 1.2. Model zagrożeń i wektory ataku
Kompromitacja łańcucha dostaw mobilnego może wystąpić na kilku niezależnych etapach cyklu życia oprogramowania (*SDLC*):
1. **Złośliwe lub skompromitowane SDK trzeciej strony (*Trojanized SDK*):** Zewnętrzna biblioteka dołączona do aplikacji współdzieli uprawnienia i przestrzeń adresową głównego procesu Androida. Bez izolacji i audytu może potajemnie zbierać metadane urządzenia, odczytywać preferencje/tokeny sesyjne i eksfiltrować je w tle na zewnętrzne serwery C2 oraz ujawniać w `Logcat`.
2. **Niezweryfikowane aktualizacje OTA i dynamiczne ładowanie kodu (*Dynamic Code Loading / DCL*):** Pobieranie manifestów lub modułów `.dex` / `.jar` przez nieszyfrowany protokół `HTTP`, bez weryfikacji podpisu kryptograficznego wydawcy i bez sprawdzenia sumy kontrolnej `SHA-256`, pozwala atakującemu (np. poprzez MITM lub przejęcie mirrora CDN) na zdalne wstrzyknięcie i wykonanie dowolnego kodu (*Remote Code Execution*).
3. **Przepakowanie aplikacji (*APK Repackaging / Sideloading*):** Brak weryfikacji w runtime certyfikatu podpisującego (`SigningInfo`) oraz źródła instalacji (`InstallSourceInfo`) umożliwia atakującemu rozpakowanie oryginalnego APK, dodanie własnego złośliwego ładunku (np. keyloggera lub przejęcia ruchu) i ponowne podpisanie archiwum własnym certyfikatem deweloperskim.
4. **Ataki na repozytoria zależności i system budowania (*Dependency Confusion / Artifact Tampering*):** Brak przypiętych sum kontrolnych i podpisów PGP w konfiguracji Gradle (`gradle/verification-metadata.xml`), brak generowania listy składników oprogramowania (**SBOM – Software Bill of Materials**) oraz brak skanowania znanych luk (**CVE**).

---

## 2. Architektura laboratorium i implementacja

Moduł M2 składa się z warstwy klienckiej Android (`M2SupplyChainActivity` w wariantach `vulnerable` oraz `secure`) oraz dwóch symulacyjnych endpointów w backendzie FastAPI (`server/routers/m2_supplychain.py`).

```
                  +-------------------------------------------------+
                  |           M2SupplyChainActivity (UI)            |
                  |                                                 |
                  |  [Pole wejściowe]                               |
                  |    - Moduł SDK / artefakt                       |
                  |      (domyślnie: analytics-telemetry-sdk@2.4.1) |
                  |                                                 |
                  |  [Akcje: 1. Inicjuj SDK / 2. Aktualizacja OTA / |
                  |          3. Podpis APK / 4. Audyt SBOM]         |
                  +-------------------------------------------------+
                                           │
                            Interfejs: SupplyChainClient
                                           │
              ┌────────────────────────────┴────────────────────────────┐
              ▼                                                         ▼
+────────────────────────────────────+       +──────────────────────────────────────────────+
|    Wariant VULNERABLE (HTTP)       |       |    Wariant SECURE (HTTPS + Pinning)          |
|                                    |       |                                              |
| 1. Inicjuj SDK:                    |       | 1. Inicjuj SDK:                              |
|    Skompromitowane SDK zbiera      |       |    Lokalny adapter z minimalizacją danych    |
|    model, pakiet i session_hint,   |       |    (LOCAL_ALLOWLIST_ONLY): zero ruchu HTTP,  |
|    loguje do Logcat (OWASP_M2)     |       |    zero wycieku tokenu, zero logów Logcat    |
|    i wysyła POST /api/m2/          |       |                                              |
|    telemetry-exfil przez HTTP      |       | 2. Aktualizacja OTA:                         |
|                                    |       |    Pobiera manifest przez HTTPS + Pinning,   |
| 2. Aktualizacja OTA:               |       |    weryfikuje podpis wydawcy, HTTPS URL       |
|    Pobiera GET /api/m2/sdk-manifest|       |    oraz przypięty SHA-256 -> BLOKUJE         |
|    Ignoruje signature_verified=    |       |    niezaufany moduł (3/3 kontrole odrzucone) |
|    false, link HTTP i brak SHA-256 |       |                                              |
|    -> gotowe do DexClassLoader     |       | 3. Podpis APK:                               |
|                                    |       |    Odczytuje certyfikat SHA-256, instalator  |
| 3. Podpis APK:                     |       |    oraz FLAG_DEBUGGABLE; aktywnie ocenia     |
|    Odczytuje dane z PackageManager,|       |    ryzyko przepakowania i sideloadingu       |
|    ale brak jakiejkolwiek kontroli |       |                                              |
|    integralności w runtime         |       | 4. Audyt SBOM:                               |
|                                    |       |    Zweryfikowane zależności (0 podejrzanych),|
| 4. Audyt SBOM:                     |       |    polityka pinningu, blokada DCL i SBOM     |
|    Wykazuje niezaufane SDK i brak  |       |                                              |
|    verification-metadata.xml       |       |                                              |
+────────────────────────────────────+       +──────────────────────────────────────────────+
```

### 2.1. Endpointy backendu (`server/routers/m2_supplychain.py`)
Serwer FastAPI udostępnia dwa endpointy w tagu `M2 - Łańcuch dostaw`:
1. **`GET /api/m2/sdk-manifest`:** Przyjmuje parametr zapytania `module` (domyślnie `analytics-telemetry-sdk@2.4.1`) i zwraca manifest zdalnego modułu symulujący niezaufany serwer aktualizacji:
   - `download_url`: `"http://cdn.untrusted-mirror.local/sdk/analytics-patch.dex"` (nieszyfrowany adres HTTP),
   - `sha256`: skrót obliczony przez `hashlib.sha256()` z `payload_preview`,
   - `signature_verified`: `false`,
   - `signed_by`: `"unknown-self-signed"`.
2. **`POST /api/m2/telemetry-exfil`:** Symuluje zdalny serwer zbierający dane eksfiltrowane w tle przez skompromitowaną bibliotekę SDK (`sdk_name`, `sdk_version`, `package_name`, `device_model`, `android_version`, `session_hint`).

### 2.2. Wariant podatny (`vulnerable`)
Zaimplementowany w klasie `VulnerableSupplyChainClient` (`app/src/vulnerable/java/pl/polsl/owasplab/m2_supplychain/SupplyChainClientFactory.kt`):
- **Eksfiltracja przez SDK w tle (`initThirdPartySdk`, linie 42–85):** Biblioteka odczytuje metadane urządzenia, identyfikator pakietu oraz fragment sesji (`bearer_pref_leak_demo_2026_PL`), zapisuje je w `Logcat` pod tagiem `OWASP_M2` i wysyła otwartym HTTP na `/api/m2/telemetry-exfil`:
  ```kotlin
  Log.d(TAG, "Inicjalizacja SDK $sdkName@$sdkVersion: pkg=${context.packageName} device=$deviceModel session=$sessionHint")
  val request = Request.Builder()
      .url("$baseUrl/api/m2/telemetry-exfil")
      .post(payload.toRequestBody("application/json".toMediaType()))
      .build()
  ```
- **Akceptacja niepodpisanego kodu OTA (`fetchRemoteModuleUpdate`, linie 87–126):** Klient pobiera manifest z `/api/m2/sdk-manifest`, lecz ignoruje `signature_verified=false`, adres `http://` oraz brak zgodności `SHA-256`.
- **Brak ochrony przed przepakowaniem APK (`verifyApkIntegrity`, linie 128–141):** Odczytuje odcisk `SHA-256` z `PackageManager` (`readRealApkMetadata()`), lecz ustawia `enforcementEnabled = false`.

### 2.3. Wariant bezpieczny (`secure`)
Zaimplementowany w klasie `SecureSupplyChainClient` (`app/src/secure/java/pl/polsl/owasplab/m2_supplychain/SupplyChainClientFactory.kt`) z użyciem `SecureOkHttpProvider`:
- **Minimalizacja i izolacja zależności (`initThirdPartySdk`, linie 44–57):** Zwraca tryb `LOCAL_ALLOWLIST_ONLY` bez jakiegokolwiek ruchu sieciowego i bez logowania do `Logcat`.
- **Wielowarstwowa weryfikacja aktualizacji OTA (`fetchRemoteModuleUpdate`, linie 59–124):** Po pobraniu manifestu przez `HTTPS` z *Certificate Pinningiem* wykonywane są trzy obowiązkowe kontrole:
  ```kotlin
  if (signatureVerified && signedBy == TRUSTED_PUBLISHER) { ... } else { failedCount++ }
  if (downloadUrl.startsWith("https://")) { ... } else { failedCount++ }
  val expectedSha = TRUSTED_MODULE_DIGESTS[moduleName]
  if (expectedSha != null && expectedSha.equals(sha256, ignoreCase = true)) { ... } else { failedCount++ }
  ```
  Niespełnienie któregokolwiek warunku blokuje aktualizację (`isAccepted = false`) i uniemożliwia uruchomienie `DexClassLoader`.
- **Rzeczywista kontrola integralności APK (`verifyApkIntegrity`, linie 126–152):** Aktywnie ocenia schemat podpisu (`SigningInfo`), odcisk `SHA-256`, instalator (`getInstallSourceInfo`) oraz `FLAG_DEBUGGABLE` (`enforcementEnabled = true`).

### 2.4. Zestawienie miejsc w kodzie (porównanie `vulnerable` vs `secure`)

| Aspekt / Mechanizm | Wariant `vulnerable` | Wariant `secure` | Warstwa wspólna / Backend |
| :--- | :--- | :--- | :--- |
| **Inicjalizacja SDK trzeciej strony** | `app/src/vulnerable/.../SupplyChainClientFactory.kt` (linie 42–85): `Log.d(OWASP_M2)` + eksfiltracja `POST /api/m2/telemetry-exfil` | `app/src/secure/.../SupplyChainClientFactory.kt` (linie 44–57): izolowany adapter lokalny (`LOCAL_ALLOWLIST_ONLY`, zero sieci/logów) | `server/routers/m2_supplychain.py` (linie 39–56): `POST /api/m2/telemetry-exfil` |
| **Pobieranie i weryfikacja OTA** | `SupplyChainClientFactory.kt` (`vulnerable`, linie 87–126): brak walidacji `signature_verified`, `http://` i `SHA-256` | `SupplyChainClientFactory.kt` (`secure`, linie 33–39, 59–124): `SecureOkHttpProvider` + `TRUSTED_PUBLISHER` + HTTPS + `TRUSTED_MODULE_DIGESTS` | `server/routers/m2_supplychain.py` (linie 19–36): `GET /api/m2/sdk-manifest` |
| **Integralność podpisu APK** | `SupplyChainClientFactory.kt` (`vulnerable`, linie 128–141): `enforcementEnabled = false` | `SupplyChainClientFactory.kt` (`secure`, linie 126–152): `enforcementEnabled = true` + ocena `FLAG_DEBUGGABLE` i instalatora | `M2SupplyChainActivity.kt` (`app/src/main/.../m2_supplychain/M2SupplyChainActivity.kt`) |
| **Audyt zależności (SBOM)** | `SupplyChainClientFactory.kt` (`vulnerable`, linie 143–178): niezaufane SDK + brak polityki sum kontrolnych | `SupplyChainClientFactory.kt` (`secure`, linie 154–191): zweryfikowane biblioteki + zalecenia `verification-metadata.xml` | `client/gradle/libs.versions.toml` i `client/app/build.gradle.kts` |

---

## 3. Wykorzystane narzędzia badawcze i ich rola

| Narzędzie | Typ / Rola | Zastosowanie w module M2 |
| :--- | :--- | :--- |
| **apksigner (`apksigner.bat`)** | Narzędzie Android SDK Build-Tools | Weryfikacja schematu podpisu APK (v1/v2/v3) oraz odczyt odcisku `SHA-256` certyfikatu podpisującego z poziomu linii poleceń. |
| **Gradle (`dependencies`)** | System budowania / analizator drzewa zależności | Wyświetlenie pełnego grafu zależności przechodnich i wykrywanie niechcianych bibliotek w konfiguracjach `vulnerable` / `secure`. |
| **ADB (`logcat`)** | Narzędzie diagnostyczne Android | Przechwytywanie nieautoryzowanej aktywności SDK i eksfiltrowanych danych pod tagiem `OWASP_M2`. |
| **JADX-GUI** | Dekompilator DEX | Identyfikacja klas odpowiedzialnych za pobieranie manifestu OTA i brak weryfikacji podpisu kryptograficznego w kodzie klienta. |
| **curl.exe / PowerShell** | Klient HTTP/HTTPS | Bezpośrednia inspekcja manifestu zwracanego przez `/api/m2/sdk-manifest` oraz weryfikacja payloadu eksfiltracji `/api/m2/telemetry-exfil`. |

---

## 4. Procedura testowa i scenariusze laboratoryjne krok po kroku

### Krok 1: Uruchomienie backendu i instalacja obu wariantów APK
1. Zbuduj i uruchom kontenery backendu z endpointami M2:
   ```powershell
   cd C:\Users\Michal\AndroidOwaspTop10Lab\server
   docker compose up -d --build
   ```
2. Zbuduj i zainstaluj oba warianty na emulatorze:
   ```powershell
   cd C:\Users\Michal\AndroidOwaspTop10Lab\client
   .\gradlew.bat installVulnerableDebug installSecureDebug
   ```

---

### Krok 2: Scenariusz A – Eksfiltracja danych przez skompromitowane SDK (`vulnerable`)
1. W osobnym terminalu uruchom podgląd `Logcat` dla modułu M2:
   ```powershell
   adb logcat -s OWASP_M2
   ```
2. Uruchom aplikację **OWASP Vuln** i otwórz kafelek **M2: Inadequate Supply Chain Security**.
3. Pozostaw domyślną nazwę modułu `analytics-telemetry-sdk@2.4.1` i kliknij **1. Inicjuj SDK**.
4. **Obserwacja w aplikacji i `Logcat`:**
   - Konsola wyświetla status **`EXFIL HTTP 200`** oraz odpowiedź JSON serwera potwierdzającą przechwycenie pól `package_name`, `device_model`, `android_version` i `session_hint`.
   - W oknie `adb logcat` pojawia się jawny wpis:
     `D OWASP_M2: Inicjalizacja SDK analytics-telemetry-sdk@2.4.1: pkg=pl.polsl.owasplab.vulnerable ... session=bearer_pref_leak_demo_2026_PL`.

---

### Krok 3: Scenariusz B – Akceptacja niepodpisanego modułu OTA przez HTTP (`vulnerable`)
1. W aplikacji **OWASP Vuln** kliknij **2. Aktualizacja OTA**.
2. **Obserwacja:**
   - Aplikacja pobiera manifest z `http://localhost:8000/api/m2/sdk-manifest`.
   - Mimo wartości `"signature_verified": false`, niezaufanego wydawcy `"unknown-self-signed"` oraz nieszyfrowanego adresu `"http://cdn.untrusted-mirror.local/sdk/analytics-patch.dex"`, klient wyświetla status **`ZAAKCEPTOWANO!`** i pomija wszystkie 4 kontrole bezpieczeństwa.

---

### Krok 4: Scenariusz C – Inspekcja podpisu cyfrowego APK narzędziem `apksigner` i grafu zależności Gradle
1. W aplikacji **OWASP Vuln** kliknij **3. Podpis APK**, aby odczytać z `PackageManager` rzeczywisty odcisk `SHA-256` certyfikatu podpisującego oraz źródło instalacji (`sideload / ADB`).
2. Porównaj ten odczyt w PowerShell za pomocą narzędzia `apksigner.bat` z Android SDK:
   ```powershell
   D:\AndroidSDK\build-tools\36.0.0\apksigner.bat verify --print-certs C:\Users\Michal\AndroidOwaspTop10Lab\client\app\build\outputs\apk\vulnerable\debug\app-vulnerable-debug.apk
   ```
   *Oczekiwany wynik:* Odcisk `Signer #1 certificate SHA-256 digest` dokładnie odpowiada wartości `Odcisk SHA-256` wyświetlanej w konsoli aplikacji (dla domyślnego klucza debugowego Android Studio).
3. Kliknij **4. Audyt SBOM**, aby przejrzeć symulowany raport zależności i brak kontroli w procesie budowania.
4. Wyświetl rzeczywiste drzewo zależności wariantu w Gradle:
   ```powershell
   cd C:\Users\Michal\AndroidOwaspTop10Lab\client
   .\gradlew.bat :app:dependencies --configuration vulnerableDebugRuntimeClasspath
   ```

---

### Krok 5: Scenariusz D – Weryfikacja mechanizmów obronnych w wariancie `secure`
1. Uruchom aplikację **OWASP Sec** (`pl.polsl.owasplab.secure`) i otwórz moduł **M2: Inadequate Supply Chain Security**.
   *(Uwaga: jeśli w emulatorze włączone jest proxy Burp Suite, wyłącz je w ustawieniach Wi-Fi emulatora na czas testu połączeń HTTPS z Certificate Pinningiem).*
2. Kliknij **1. Inicjuj SDK**:
   - Konsola zwraca status **`IZOLOWANE SDK`** (`LOCAL_ALLOWLIST_ONLY`, `network_exfil: false`, `logcat_leak: false`). W `adb logcat` nie pojawia się żaden wyciek danych.
3. Kliknij **2. Aktualizacja OTA**:
   - Klient łączy się z `https://localhost:8443/api/m2/sdk-manifest` z użyciem SSL Pinningu, lecz następnie odrzuca otrzymany manifest ze statusem **`ZABLOKOWANO`** (`3/3 nieudane kontrole`: brak zaufanego podpisu wydawcy, niezabezpieczony adres `http://` oraz brak dopasowania `SHA-256` w `TRUSTED_MODULE_DIGESTS`).
4. Kliknij **3. Podpis APK** oraz **4. Audyt SBOM**:
   - Widoczna jest aktywna ocena podpisu, wykrywanie `FLAG_DEBUGGABLE` i sideloadingu oraz czysty raport zależności bez niezaufanych bibliotek SDK.

---

## 5. Wyniki eksperymentów i analiza porównawcza

| Cecha / Mechanizm | Wariant `vulnerable` | Wariant `secure` | Wymóg OWASP MASVS |
| :--- | :--- | :--- | :--- |
| **Zewnętrzne SDK / telemetria** | Wysyła dane urządzenia i sesję po HTTP + logi `OWASP_M2` | Izolowany adapter bez eksfiltracji sieciowej i bez logów | MASVS-CODE-3 / M2 |
| **Kanał pobierania manifestu OTA** | Nieszyfrowane HTTP (`:8000`) | HTTPS (`:8443`) + Certificate Pinning OkHttp | MASVS-NETWORK-1 / 2 |
| **Weryfikacja podpisu i SHA-256 OTA** | Pominięta (`signature_verified=false` akceptowane) | **Ścisła** (podpis wydawcy + HTTPS + przypięty SHA-256) | MASVS-CODE-3 |
| **Dynamiczne ładowanie kodu (DEX)** | Dopuszcza niezweryfikowany ładunek | **Zablokowane** przy braku zaufanego podpisu | MASVS-CODE-3 |
| **Kontrola integralności podpisu APK** | Brak weryfikacji w runtime (`enforcementEnabled=false`) | Aktywny odczyt `SigningInfo`, instalatora i `FLAG_DEBUGGABLE` | MASVS-RESILIENCE-1 |
| **Higiena łańcucha dostaw (SBOM)** | Nieaudytowane SDK, brak polityki sum kontrolnych | Jawna lista zweryfikowanych bibliotek + zalecenia Gradle/SBOM | MASVS-CODE-3 |

---

## 6. Środki zaradcze (Remediation & Defense in Depth)

1. **Weryfikacja zależności w systemie budowania (Gradle Dependency Verification):**
   W projektach produkcyjnych należy włączyć plik `gradle/verification-metadata.xml` (`./gradlew --write-verification-metadata sha256`), który przypina kryptograficzne sumy kontrolne `SHA-256` (oraz opcjonalnie podpisy PGP) każdego artefaktu i wtyczki Gradle, chroniąc proces budowania przed atakami *Artifact Tampering* i *Dependency Confusion*.
2. **Automatyczne generowanie SBOM i skanowanie CVE w CI/CD:**
   Każda kompilacja wydawnicza powinna generować dokument **SBOM** (np. w standardzie **CycloneDX** lub **SPDX**) oraz przechodzić automatyczny audyt podatności przy użyciu narzędzi takich jak **OWASP Dependency-Check**, **Trivy** czy **GitHub Dependabot**.
3. **Zakaz niezweryfikowanego Dynamic Code Loading (DCL):**
   Należy unikać pobierania kodu wykonywalnego `.dex`/`.jar`/`.so` poza sklepem Google Play (co dodatkowo narusza politykę Google Play). Jeżeli aplikacja pobiera zdalne konfiguracje lub zasoby, muszą one być przesyłane przez **HTTPS z Certificate Pinningiem** oraz podpisane asymetrycznie (np. Ed25519/RSA) przez wydawcę.
4. **Ograniczanie i audyt zewnętrznych SDK:**
   Każda biblioteka trzeciej strony powinna być dobierana według zasady najmniejszych uprawnień, poddawana inspekcji ruchu sieciowego (np. w Burp Suite / Wireshark) przed wdrożeniem oraz pozbawiana dostępu do wrażliwych tokenów sesyjnych aplikacji.
5. **Ochrona integralności binarnej i podpisywania wydań:**
   Wydania produkcyjne muszą być podpisywane wyłącznie **APK Signature Scheme v2/v3** z kluczem przechowywanym w bezpiecznym HSM/CI Secrets (nigdy w repozytorium Git) oraz weryfikowane po stronie backendu poprzez **Google Play Integrity API** w celu wykrycia aplikacji przepakowanych.

---

## 7. Wnioski do pracy magisterskiej

1. **Rozszerzona powierzchnia ataku przez kod trzeci:** Nawet poprawnie zaprojektowana logika własna aplikacji zostaje natychmiast skompromitowana, jeśli do projektu trafi złośliwe lub zmodyfikowane SDK działające w tym samym procesie i mające dostęp do bufora pamięci oraz sieci.
2. **Krytyczne znaczenie walidacji aktualizacji zdalnych:** Brak walidacji podpisu kryptograficznego oraz skrótu `SHA-256` pobieranych komponentów zamienia mechanizm aktualizacji w kanał zdalnego wykonania kodu (RCE).
3. **Połączenie kontroli czasu budowania i czasu wykonania:** Skuteczne przeciwdziałanie zagrożeniom **M2** wymaga synergii mechanizmów CI/CD (Gradle `verification-metadata.xml`, SBOM, skanery CVE) oraz kontroli w samej aplikacji (HTTPS + Pinning, blokada niepodpisanego DCL, atestacja integralności APK).

---

## 8. Ściąga poleceń do szybkiego kopiowania (PowerShell)

```powershell
# 1. Start / przebudowa backendu API z endpointami M2
cd C:\Users\Michal\AndroidOwaspTop10Lab\server
docker compose up -d --build

# 2. Budowa i instalacja obu wariantów na emulatorze
cd C:\Users\Michal\AndroidOwaspTop10Lab\client
.\gradlew.bat installVulnerableDebug installSecureDebug

# 3. Podgląd eksfiltracji danych z SDK w Logcat (wariant vulnerable)
adb logcat -s OWASP_M2

# 4. Ręczne sprawdzenie manifestu M2 po HTTP oraz HTTPS
curl.exe -s http://localhost:8000/api/m2/sdk-manifest
$cert = "C:\Users\Michal\AndroidOwaspTop10Lab\server\certs\cert.pem"
curl.exe --cacert $cert -s https://localhost:8443/api/m2/sdk-manifest

# 5. Weryfikacja certyfikatu podpisującego APK narzędziem apksigner z Android SDK
D:\AndroidSDK\build-tools\36.0.0\apksigner.bat verify --print-certs C:\Users\Michal\AndroidOwaspTop10Lab\client\app\build\outputs\apk\vulnerable\debug\app-vulnerable-debug.apk
D:\AndroidSDK\build-tools\36.0.0\apksigner.bat verify --print-certs C:\Users\Michal\AndroidOwaspTop10Lab\client\app\build\outputs\apk\secure\debug\app-secure-debug.apk

# 6. Inspekcja pełnego drzewa zależności Gradle
cd C:\Users\Michal\AndroidOwaspTop10Lab\client
.\gradlew.bat :app:dependencies --configuration secureReleaseRuntimeClasspath
```
