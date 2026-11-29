# M01: Improper Credential Usage (Niewłaściwe Użycie Poświadczeń)

Dokumentacja laboratoryjna i opracowanie badawcze na potrzeby pracy magisterskiej.

---

## 1. Wprowadzenie teoretyczne i klasyfikacja OWASP

### 1.1. Definicja i ramy OWASP Mobile Top 10
Kategoria **M1: Improper Credential Usage** (według klasyfikacji **OWASP Mobile Top 10 2024**) zajmuje pierwsze miejsce na liście najkrytyczniejszych zagrożeń bezpieczeństwa aplikacji mobilnych. Obejmuje ona błędy projektowe i implementacyjne związane z zaszywaniem poświadczeń na stałe w kodzie źródłowym lub zasobach aplikacji (*Hardcoded Credentials*), przechowywaniem tajnych kluczy API w formie łatwo odwracalnej przez analizę statyczną, stosowaniem ukrytych kont serwisowych (*Backdoors*), a także niekontrolowanym ujawnianiem sekretów w logach diagnostycznych.

W standardzie **OWASP MASVS (Mobile Application Security Verification Standard)** wymagania powiązane z tym obszarem zdefiniowano w kilku domenach:
- **MASVS-AUTH-1:** Aplikacja uwierzytelnia użytkownika w sposób bezpieczny, oparty wyłącznie na weryfikacji po stronie serwera (brak lokalnego omijania autoryzacji i kont serwisowych).
- **MASVS-STORAGE-1 / MASVS-STORAGE-2:** Dynamicznie uzyskane tokeny sesyjne są chronione kryptograficznie (Android Keystore / `EncryptedSharedPreferences`) oraz nie wyciekają przez logi systemowe (`Logcat`).
- **MASVS-CODE-2 / MASVS-RESILIENCE:** Wrażliwe klucze uwierzytelniające do backendu nie są zaszyte w kodzie bajtowym DEX ani w zasobach APK.

### 1.2. Model zagrożeń i wektory ataku
Plik **APK** (lub **AAB**) dystrybuowany do użytkowników końcowych jest w istocie archiwum ZIP, nad którym atakujący ma pełną kontrolę fizyczną. Wbrew założeniom części programistów, kompilacja kodu Kotlin/Java do bajtkodu Dalvik/ART (`classes.dex`) oraz kompilacja zasobów XML (`resources.arsc`) **nie stanowią żadnego zabezpieczenia poufności**:
1. **Dekompilacja pliku APK (`JADX-GUI`, `CFR`, `Fernflower`):** Pozwala w kilka sekund odtworzyć niemal identyczny kod źródłowy klas aplikacji, w tym wszystkie stałe tekstowe (`const val`, pola `companion object`, konfiguracje `BuildConfig`).
2. **Rozpakowanie zasobów XML (`apktool`):** Dekoduje binarny format `resources.arsc` z powrotem do czytelnych plików `res/values/strings.xml`, ujawniając zaszyte tam tokeny zapasowe, klucze SDK czy adresy wewnętrzne.
3. **Przejmowanie kluczy API i nadużycia poza aplikacją (API Replay / Quota Abuse):** Wyciągnięty z APK statyczny nagłówek `X-API-Key` może zostać użyty z poziomu skryptu (`curl`, Python, Burp Repeater) bezpośrednio przeciwko serwerowi API z pominięciem aplikacji mobilnej.
4. **Ukryte konta serwisowe i backdoory offline:** Warunkowe ścieżki logowania zaszyte w kodzie klienckim omijają uwierzytelnianie serwerowe i przyznają lokalny dostęp administracyjny bez wiedzy backendu.
5. **Wyciek poświadczeń do `Logcat`:** Logowanie loginów, haseł, sekretów HMAC i kluczy API za pomocą `Log.d()` umożliwia ich odczyt przez narzędzia ADB lub procesy z dostępem do bufora logów na urządzeniach testowych/zrootowanych.

Konsekwencją podatności M1 jest całkowite przejęcie dostępu do chronionych endpointów API, eskalacja uprawnień przez konta backdoorowe, kradzież danych biznesowych oraz kompromitacja sekretów kryptograficznych (np. kluczy HMAC).

---

## 2. Architektura laboratorium i implementacja

Moduł M1 łączy warstwę kliencką Android (`M1CredentialsActivity` w wariantach `vulnerable` oraz `secure`) z dedykowanymi endpointami uwierzytelniania i usług serwisowych w backendzie FastAPI (`server/routers/m1_credentials.py`).

```
                  +----------------------------------------------+
                  |          M1CredentialsActivity (UI)          |
                  |                                              |
                  |  [Pola wejściowe]                            |
                  |    - Użytkownik (domyślnie: admin)           |
                  |    - Hasło      (domyślnie: admin123)        |
                  |                                              |
                  |  [Akcje: Zaloguj / Wywołaj API / Audyt /     |
                  |          Wyczyść sesję]                      |
                  +----------------------------------------------+
                                         │
                         Interfejs: CredentialClient
                                         │
             ┌───────────────────────────┴───────────────────────────┐
             ▼                                                       ▼
+──────────────────────────────────+       +──────────────────────────────────────────────+
|   Wariant VULNERABLE (HTTP)      |       |   Wariant SECURE (HTTPS + Pinning)           |
|                                  |       |                                              |
| 1. Zaszyte sekrety w kodzie/XML: |       | 1. Zero statycznych sekretów w APK/XML:      |
|    - HARDCODED_API_KEY           |       |    - Brak kluczy API w kodzie DEX            |
|    - SERVICE_HMAC_SECRET         |       |    - Brak zapasowych tokenów w strings.xml   |
|    - m1_backup_api_token (XML)   |       |    - Brak backdoorów w logice logowania      |
|                                  |       |                                              |
| 2. Backdoor offline:             |       | 2. Uwierzytelnianie wyłącznie na serwerze:   |
|    support_admin /               |       |    POST /api/m1/session-token (HTTPS)        |
|    OwaspSupport#2026!            |       |    -> dynamiczny, krótkotrwały token Bearer  |
|                                  |       |                                              |
| 3. Wyciek w Logcat (OWASP_M1)    |       | 3. Magazyn sesji:                            |
|    Log.d(...) z hasłem i kluczem |       |    EncryptedSharedPreferences + MasterKey    |
|                                  |       |    (Android Keystore AES-256-GCM)            |
| 4. Wywołanie API bez logowania:  |       |                                              |
|    GET /api/m1/unsecure-service-data      |       | 4. Wywołanie API & wylogowanie:              |
|    z nagłówkiem X-API-Key        |       |    GET /api/m1/secure-service-data (Bearer)  |
|    (działa mimo "Wyczyść sesję") |       |    DELETE /api/m1/session-token (unieważnia) |
+──────────────────────────────────+       +──────────────────────────────────────────────+
```

### 2.1. Endpointy backendu (`server/routers/m1_credentials.py`)
Serwer FastAPI wystawia cztery dedykowane endpointy w grupie `M1 - Poświadczenia`:
1. **`POST /api/m1/session-token`:** Weryfikuje dane logowania (`admin` / `admin123`) i generuje losowy, dynamiczny token `Bearer` (`secrets.token_urlsafe(24)`) o czasie życia 900 sekund (`M1_TOKEN_TTL_SECONDS`).
2. **`DELETE /api/m1/session-token`:** Unieważnia aktywny token `Bearer` w słowniku sesji `M1_DYNAMIC_TOKENS`.
3. **`GET /api/m1/unsecure-service-data`:** Symuluje uprzywilejowany endpoint serwisowy chroniony wyłącznie statycznym nagłówkiem `X-API-Key` (`STATIC_M1_API_KEY = "owasp_lab_live_api_key_9f8a7b6c5d4e3f2a"`). Każdy podmiot znający ten klucz może wywoływać endpoint z zewnątrz.
4. **`GET /api/m1/secure-service-data`:** Wymaga ważnego, dynamicznego tokenu w nagłówku `Authorization: Bearer <token>`. Brak sesji lub jej wygaśnięcie/unieważnienie skutkuje kodem `HTTP 401 Unauthorized`.

### 2.2. Wariant podatny (`vulnerable`)
Zaimplementowany w klasie `VulnerableCredentialClient` (`app/src/vulnerable/java/pl/polsl/owasplab/m1_credentials/CredentialClientFactory.kt`) oraz pliku zasobów `app/src/vulnerable/res/values/strings.xml`:
- **Statyczne sekrety w kodzie DEX:**
  ```kotlin
  companion object {
      private const val TAG = "OWASP_M1"
      private const val HARDCODED_API_KEY = "owasp_lab_live_api_key_9f8a7b6c5d4e3f2a"
      private const val SERVICE_HMAC_SECRET = "SuperSecretBackendKey!2026"
      private const val BACKDOOR_USER = "support_admin"
      private const val BACKDOOR_PASS = "OwaspSupport#2026!"
  }
  ```
- **Sekret w zasobach XML (`app/src/vulnerable/res/values/strings.xml`):**
  ```xml
  <!-- M1: twardo zakodowany token zapasowy w zasobach XML aplikacji podatnej -->
  <string name="m1_backup_api_token" translatable="false">bk_live_hardcoded_xml_token_2026_PL</string>
  ```
- **Lokalny backdoor offline:** Jeśli użytkownik poda `support_admin` / `OwaspSupport#2026!`, metoda `authenticate()` pomija komunikację z serwerem i przyznaje dostęp lokalny z użyciem `R.string.m1_backup_api_token`.
- **Wyciek poświadczeń w `Logcat`:** Każda próba logowania i wywołania API zapisuje wrażliwe dane do logu pod tagiem `OWASP_M1`:
  ```kotlin
  Log.d(
      TAG,
      "Logowanie user=$username pass=$password apiKey=$HARDCODED_API_KEY hmac=$SERVICE_HMAC_SECRET"
  )
  ```
- **Dostęp bez uwierzytelnienia użytkownika:** Przycisk `2. Wywołaj API` zawsze wysyła statyczny `X-API-Key` do `/api/m1/unsecure-service-data` — nawet po kliknięciu `4. Wyczyść sesję`.

### 2.3. Wariant bezpieczny (`secure`)
Zaimplementowany w klasie `SecureCredentialClient` (`app/src/secure/java/pl/polsl/owasplab/m1_credentials/CredentialClientFactory.kt`) z wykorzystaniem współdzielonego dostawcy przypiętego klienta TLS `SecureOkHttpProvider` (`app/src/secure/java/pl/polsl/owasplab/utils/SecureOkHttpProvider.kt`):
- **Brak sekretów w APK:** Wariant `secure` nie posiada żadnych stałych kluczy API, sekretów HMAC, kont zapasowych ani wpisów w `app/src/secure/res/values/strings.xml`.
- **Wyłączne uwierzytelnianie serwerowe przez HTTPS + Certificate Pinning:** Próba użycia konta `support_admin` trafia do `POST /api/m1/session-token` i zostaje odrzucona przez serwer kodem `HTTP 401`.
- **Bezpieczny magazyn tokenu sesyjnego:** Dynamiczny token zwrócony przez backend jest zapisywany w `EncryptedSharedPreferences` (`m1_secure_session`) z kluczem głównym `MasterKey.KeyScheme.AES256_GCM` chronionym przez **Android Keystore**:
  ```kotlin
  private val masterKey: MasterKey by lazy {
      MasterKey.Builder(context).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build()
  }
  private val securePrefs: SharedPreferences by lazy {
      EncryptedSharedPreferences.create(
          context, "m1_secure_session", masterKey,
          EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
          EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
      )
  }
  ```
- **Pełny cykl życia sesji:** Przed zalogowaniem lub po kliknięciu `4. Wyczyść sesję` (`clearSession()` wywołuje `DELETE /api/m1/session-token` i czyści `EncryptedSharedPreferences`), żądanie `GET /api/m1/secure-service-data` kończy się kodem `HTTP 401 Unauthorized`.

### 2.4. Zestawienie miejsc w kodzie (porównanie `vulnerable` vs `secure`)

| Aspekt / Mechanizm | Wariant `vulnerable` | Wariant `secure` | Warstwa wspólna / Backend |
| :--- | :--- | :--- | :--- |
| **Sekrety w kodzie DEX** | `app/src/vulnerable/.../CredentialClientFactory.kt` (linie 26–32): `HARDCODED_API_KEY`, `SERVICE_HMAC_SECRET`, `BACKDOOR_USER`/`PASS` | `app/src/secure/.../CredentialClientFactory.kt` (linie 29–34): wyłącznie nazwy kluczy preferencji, zero sekretów | Interfejs `CredentialClient` (`app/src/main/.../m1_credentials/CredentialClient.kt`, linie 35–40) |
| **Sekret w zasobach XML** | `app/src/vulnerable/res/values/strings.xml` (linia 4): `m1_backup_api_token` | `app/src/secure/res/values/strings.xml` (linie 1–3): wyłącznie `app_name` | — |
| **Logowanie i backdoor offline** | `CredentialClientFactory.kt` (`vulnerable`, linie 38–60): `Log.d(TAG, ...)` + `if (username == BACKDOOR_USER && ...)` | `CredentialClientFactory.kt` (`secure`, linie 55–92): brak logów `Logcat` i brak lokalnego obejścia; żądanie HTTPS do serwera | `server/routers/m1_credentials.py` (linie 19–43): `POST /api/m1/session-token` (`secrets.token_urlsafe(24)`) |
| **Autoryzacja wywołań API** | `CredentialClientFactory.kt` (`vulnerable`, linie 94–113): stały nagłówek `X-API-Key` | `CredentialClientFactory.kt` (`secure`, linie 94–118): dynamiczny `Authorization: Bearer <token>` | `server/routers/m1_credentials.py`: `/api/m1/unsecure-service-data` (linie 60–80) vs `/api/m1/secure-service-data` (linie 83–114) |
| **Przechowywanie i czyszczenie sesji** | `CredentialClientFactory.kt` (`vulnerable`, linia 36 i 155–159): zwykłe pole `sessionToken` w RAM; `clearSession()` nie blokuje `X-API-Key` | `CredentialClientFactory.kt` (`secure`, linie 39–53 i 157–171): `EncryptedSharedPreferences` + `MasterKey` + `DELETE /api/m1/session-token` | `server/routers/m1_credentials.py` (linie 46–57): `DELETE /api/m1/session-token` |

---

## 3. Wykorzystane narzędzia badawcze i ich rola

| Narzędzie | Typ / Rola | Zastosowanie w module M1 |
| :--- | :--- | :--- |
| **JADX-GUI** | Dekompilator DEX -> Java/Kotlin | Statyczna analiza kodu bajtowego APK, lokalizacja stałych `HARDCODED_API_KEY`, `SERVICE_HMAC_SECRET` oraz logiki backdoora `support_admin`. |
| **apktool** | Dekoder archiwum APK | Rozpakowanie zasobów binarnych `resources.arsc` i odczyt zaszytego tokenu `m1_backup_api_token` z `res/values/strings.xml`. |
| **ADB (`logcat`)** | Narzędzie diagnostyczne Android | Przechwytywanie strumienia logów systemowych w czasie rzeczywistym w celu wykrycia wycieku haseł i kluczy API (`OWASP_M1`). |
| **curl.exe / PowerShell** | Klient HTTP/HTTPS | Odtworzenie ataku poza aplikacją mobilną (wywołanie `/api/m1/unsecure-service-data` przy użyciu klucza wykradzionego z APK). |
| **Docker Engine** | Wirtualizacja kontenerowa | Uruchomienie izolowanego backendu API wystawiającego endpointy `/api/m1/*` na HTTP (`8000`) i HTTPS (`8443`). |

---

## 4. Procedura testowa i scenariusze laboratoryjne krok po kroku

### Krok 1: Uruchomienie backendu i instalacja wariantów APK
1. Uruchom oba kontenery serwera API (jeśli jeszcze nie działają lub po aktualizacji kodu):
   ```powershell
   cd C:\Users\Michal\AndroidOwaspTop10Lab\server
   docker compose up -d --build
   ```
2. Zbuduj i zainstaluj warianty `vulnerable` oraz `secure` na emulatorze:
   ```powershell
   cd C:\Users\Michal\AndroidOwaspTop10Lab\client
   .\gradlew.bat installVulnerableDebug installSecureDebug
   ```
   *(Jeśli w emulatorze było wcześniej ustawione proxy Burp Suite na `10.0.2.2:8080`, a Burp jest zamknięty, wyłącz proxy w ustawieniach Wi-Fi emulatora lub uruchom Burp Suite).*

---

### Krok 2: Scenariusz A – Nadużycie statycznego klucza API i lokalnego backdoora (`vulnerable`)
1. Uruchom aplikację **OWASP Vuln** i otwórz kafelek **M1: Improper Credential Usage**.
2. **Wywołanie API bez logowania użytkownika:**
   - Kliknij **4. Wyczyść sesję**, a następnie od razu kliknij **2. Wywołaj API**.
   - **Obserwacja:** Mimo braku aktywnej sesji użytkownika serwer odpowiada kodem **`HTTP 200`** (`"service_tier": "admin-privileged"`), ponieważ klient wysłał stały nagłówek `X-API-Key: owasp_lab_live_api_key_9f8a7b6c5d4e3f2a` zaszyty w kodzie.
   - W konsoli pojawia się gotowe polecenie `curl.exe` do odtworzenia żądania spoza telefonu.
3. **Audyt sekretów w aplikacji:**
   - Kliknij **3. Audyt sekretów**, aby wyświetlić podsumowanie wszystkich 4 artefaktów zaszytych w wariancie `vulnerable`.
4. **Wykorzystanie backdoora serwisowego (offline):**
   - Wpisz w formularzu:
     - **Użytkownik:** `support_admin`
     - **Hasło:** `OwaspSupport#2026!`
   - Kliknij **1. Zaloguj**.
   - **Obserwacja:** Konsola wyświetla status **`BACKDOOR!`** i token `bk_live_hardcoded_xml_token_2026_PL` — autoryzacja nastąpiła całkowicie lokalnie bez jakiegokolwiek zapytania sieciowego do serwera.

---

### Krok 3: Scenariusz B – Wyciek poświadczeń i kluczy w logach `Logcat`
1. W terminalu PowerShell uruchom podgląd logów filtrowany po tagu `OWASP_M1`:
   ```powershell
   adb logcat -s OWASP_M1
   ```
2. W aplikacji **OWASP Vuln** kliknij **1. Zaloguj** (np. z danymi `admin` / `admin123`) oraz **2. Wywołaj API**.
3. **Obserwacja w terminalu:**
   ```text
   D OWASP_M1: Logowanie user=admin pass=admin123 apiKey=owasp_lab_live_api_key_9f8a7b6c5d4e3f2a hmac=SuperSecretBackendKey!2026
   D OWASP_M1: Wywołanie /api/m1/unsecure-service-data z zaszytym X-API-Key=owasp_lab_live_api_key_9f8a7b6c5d4e3f2a
   ```
   Aplikacja zapisuje w jawnym buforze logów zarówno hasło użytkownika, jak i klucze systemowe.

---

### Krok 4: Scenariusz C – Statyczna ekstrakcja poświadczeń z pliku APK i atak API Replay
1. Zbuduj lub wskaż wygenerowany plik APK wariantu podatnego:
   `C:\Users\Michal\AndroidOwaspTop10Lab\client\app\build\outputs\apk\vulnerable\debug\app-vulnerable-debug.apk`
2. **Analiza w JADX-GUI:**
   - Otwórz powyższy plik `.apk` w programie **JADX-GUI**.
   - Wyszukaj frazę `VulnerableCredentialClient` lub `owasp_lab_live` (skrót `Ctrl+Shift+F`).
   - Zobaczysz jawne deklaracje pól `HARDCODED_API_KEY`, `SERVICE_HMAC_SECRET`, `BACKDOOR_USER` oraz `BACKDOOR_PASS` w zrekonstruowanym kodzie Java/Kotlin.
3. **Analiza zasobów za pomocą `aapt2.exe` (Android SDK) lub `apktool`:**
   - Za pomocą wbudowanego w Android SDK narzędzia `aapt2.exe` (bez dodatkowej instalacji):
     ```powershell
     D:\AndroidSDK\build-tools\36.0.0\aapt2.exe dump resources C:\Users\Michal\AndroidOwaspTop10Lab\client\app\build\outputs\apk\vulnerable\debug\app-vulnerable-debug.apk | Select-String -Pattern "m1_backup_api_token" -Context 0,1
     ```
     *Oczekiwany wynik:* `resource 0x7f0f003c string/m1_backup_api_token` → `() "bk_live_hardcoded_xml_token_2026_PL"`.
4. **Atak API Replay poza aplikacją mobilną (PowerShell):**
   Wykorzystaj wykradziony z APK klucz `X-API-Key` do bezpośredniego odpytania API z komputera atakującego:
   ```powershell
   curl.exe -s http://localhost:8000/api/m1/unsecure-service-data -H "X-API-Key: owasp_lab_live_api_key_9f8a7b6c5d4e3f2a"
   ```
   *Oczekiwany wynik:* Serwer zwraca uprzywilejowane dane JSON (`"service_tier": "admin-privileged"`, wewnętrzny webhook wdrożeniowy), mimo że żądanie nie pochodzi z aplikacji Android.

---

### Krok 5: Scenariusz D – Weryfikacja wariantu bezpiecznego (`secure`)
1. Uruchom aplikację **OWASP Sec** (`pl.polsl.owasplab.secure`) i przejdź do modułu **M1: Improper Credential Usage**.
   *(Uwaga: jeśli w emulatorze ustawione jest proxy Burp Suite na `10.0.2.2:8080`, połączenie HTTPS w module M1 zostanie zablokowane przez Certificate Pinning z błędem `SSLHandshakeException` — przed testem funkcji M1 wyłącz proxy w ustawieniach Wi-Fi emulatora).*
2. **Test braku dostępu przed uwierzytelnieniem:**
   - Kliknij **2. Wywołaj API** bez uprzedniego logowania.
   - **Obserwacja:** Brak zapisanego tokenu w `EncryptedSharedPreferences`; backend zwraca **`HTTP 401`** (`"Brak nagłówka Authorization: Bearer."`).
3. **Test odrzucenia konta backdoorowego:**
   - Wpisz `support_admin` / `OwaspSupport#2026!` i kliknij **1. Zaloguj**.
   - **Obserwacja:** Żądanie trafia do `POST /api/m1/session-token` na serwerze, który odrzuca nieznane konto kodem **`HTTP 401`**.
4. **Logowanie właściwym kontem i cykl życia dynamicznego tokenu:**
   - Wpisz `admin` / `admin123` i kliknij **1. Zaloguj**.
   - **Obserwacja:** Backend zwraca losowy, krótkotrwały token Bearer (`HTTP 200`), który zostaje zaszyfrowany i zapisany w `EncryptedSharedPreferences`.
   - Kliknij **2. Wywołaj API** -> serwer zwraca **`HTTP 200`** (`"auth_method": "dynamic_bearer_session"`).
   - Kliknij **3. Audyt sekretów** -> brak jakichkolwiek stałych kluczy, widoczny jedynie zamaskowany token sesyjny z `EncryptedSharedPreferences`.
   - Kliknij **4. Wyczyść sesję**, a następnie ponownie **2. Wywołaj API** -> aplikacja wysłała `DELETE /api/m1/session-token` i wyczyściła magazyn szyfrowany, więc serwer znów odmawia dostępu kodem **`HTTP 401`**.
5. **Weryfikacja dekompilacji APK `secure`:**
   Po otwarciu `app-secure-debug.apk` w JADX-GUI wyszukiwanie fraz `owasp_lab_live_api_key`, `SuperSecretBackendKey`, `OwaspSupport` oraz `bk_live_hardcoded` daje **zero wyników**.

---

## 5. Wyniki eksperymentów i analiza porównawcza

| Cecha / Mechanizm | Wariant `vulnerable` | Wariant `secure` | Wymóg OWASP MASVS |
| :--- | :--- | :--- | :--- |
| **Klucz `X-API-Key` w kodzie DEX** | Zaszyty na stałe (`HARDCODED_API_KEY`) | **Brak** | MASVS-CODE-2 / M1 |
| **Sekrety kryptograficzne w kodzie** | Zaszyty `SERVICE_HMAC_SECRET` | **Brak** | MASVS-STORAGE-1 |
| **Tokeny zapasowe w `strings.xml`** | Zaszyty `m1_backup_api_token` | **Brak** | MASVS-STORAGE-1 |
| **Lokalny backdoor w logice logowania** | Aktywny (`support_admin`) | **Brak** (weryfikacja wyłącznie serwerowa) | MASVS-AUTH-1 |
| **Logowanie poświadczeń w `Logcat`** | Jawne logi (`OWASP_M1`) z hasłem i kluczem | **Brak** logowania sekretów | MASVS-STORAGE-2 |
| **Autoryzacja wywołań API** | Statyczny `X-API-Key` (działa po wylogowaniu) | Dynamiczny token `Bearer` z TTL (900 s) | MASVS-AUTH-1 |
| **Przechowywanie tokenu sesyjnego** | Zmienna w pamięci / brak szyfrowania | `EncryptedSharedPreferences` + Android Keystore | MASVS-STORAGE-1 |
| **Kanał transmisji poświadczeń** | HTTP (`:8000`) | HTTPS (`:8443`) + Certificate Pinning | MASVS-NETWORK-1 / 2 |

---

## 6. Środki zaradcze (Remediation & Defense in Depth)

1. **Zero sekretów po stronie klienta mobilnego:**
   Aplikacja mobilna jest środowiskiem publicznym i nie powinna zawierać prywatnych kluczy API uprawniających do operacji administracyjnych, kluczy podpisujących HMAC ani haseł serwisowych. Jeżeli aplikacja musi korzystać z zewnętrznych API (np. mapy, płatności, AI), komunikacja wymagająca prywatnego klucza powinna przechodzić przez własny serwer pośredniczący (**Backend-for-Frontend / API Proxy**).
2. **Dynamiczne, krótkotrwałe tokeny zamiast kluczy statycznych:**
   Dostęp do zasobów powinien opierać się na indywidualnym uwierzytelnieniu użytkownika (np. **OAuth 2.0 + PKCE** bez `client_secret` lub sesyjne tokeny JWT z krótkim czasem życia oraz rotacją *Refresh Tokenów*) wraz z możliwością ich natychmiastowego unieważnienia na serwerze (`DELETE /api/m1/session-token`).
3. **Bezpieczne przechowywanie tokenów na urządzeniu:**
   Wydane przez serwer tokeny sesyjne należy przechowywać wyłącznie w `EncryptedSharedPreferences` lub szyfrowanym DataStore z kluczem w sprzętowym module **Android Keystore**.
4. **Atestacja aplikacji i urządzenia:**
   W celu ograniczenia wywołań API spoza oryginalnej aplikacji mobilnej (API Replay) stosuje się mechanizm **Google Play Integrity API** (weryfikacja integralności binarnej APK i urządzenia po stronie backendu przed wydaniem tokenu sesyjnego) oraz ograniczanie kluczy usługowych (np. Google Maps SDK) do konkretnego `packageName` i odcisku SHA-1 certyfikatu podpisującego APK.
5. **Higiena logów i automatyzacja wykrywania sekretów w CI/CD:**
   W wariantach produkcyjnych (`release`) należy automatycznie usuwać wywołania `Log.d`/`Log.v` (reguła `-assumenosideeffects` w R8/ProGuard) oraz wdrożyć w potokach CI/CD skanery sekretów (np. **Gitleaks**, **TruffleHog**) i reguły analizy statycznej (**Android Lint**, **MobSF**).

---

## 7. Wnioski do pracy magisterskiej

1. **Złudna poufność kodu klienckiego:** Dekompilacja w JADX-GUI oraz dekompresja zasobów narzędziem `apktool` dowodzą, że jakikolwiek sekret zaszyty w kodzie Kotlin/Java, pliku `BuildConfig` lub zasobach XML staje się publicznie dostępny natychmiast po publikacji pliku APK.
2. **Natychmiastowa eskalacja do ataku z zewnątrz:** Pozyskanie statycznego klucza `X-API-Key` z binarnego pliku aplikacji pozwala napastnikowi całkowicie pominąć interfejs mobilny oraz zabezpieczenia klienckie i wykonywać uprzywilejowane zapytania bezpośrednio z linii poleceń (`curl.exe`).
3. **Znaczenie dynamicznego cyklu życia sesji:** Zastąpienie stałych kluczy krótkotrwałymi tokenami wydawanymi przez serwer (w połączeniu z szyfrowanym magazynem `EncryptedSharedPreferences` i transmisją HTTPS z *Certificate Pinningiem*) skutecznie eliminuje podatność M1 i pozwala w pełni kontrolować oraz odwoływać dostęp po stronie backendu.

---

## 8. Ściąga poleceń do szybkiego kopiowania (PowerShell)

```powershell
# 1. Start / przebudowa backendu API z endpointami M1
cd C:\Users\Michal\AndroidOwaspTop10Lab\server
docker compose up -d --build

# 2. Budowa i instalacja obu wariantów na emulatorze
cd C:\Users\Michal\AndroidOwaspTop10Lab\client
.\gradlew.bat installVulnerableDebug installSecureDebug

# 3. Podgląd wycieku poświadczeń i kluczy API w Logcat (wariant vulnerable)
adb logcat -s OWASP_M1

# 4. Atak API Replay spoza aplikacji przy użyciu klucza wyodrębnionego z APK
curl.exe -s http://localhost:8000/api/m1/unsecure-service-data -H "X-API-Key: owasp_lab_live_api_key_9f8a7b6c5d4e3f2a"

# 5. Weryfikacja bezpiecznego endpointu M1 przez HTTPS:
#    a) bez tokenu -> oczekiwane HTTP 401 Unauthorized
$cert = "C:\Users\Michal\AndroidOwaspTop10Lab\server\certs\cert.pem"
curl.exe --cacert $cert -i -s https://localhost:8443/api/m1/secure-service-data

#    b) pobranie dynamicznego tokenu i autoryzowane wywołanie -> HTTP 200 OK
$token = (curl.exe --cacert $cert -s -X POST https://localhost:8443/api/m1/session-token -H "Content-Type: application/json" -d '{\"username\":\"admin\",\"password\":\"admin123\"}' | ConvertFrom-Json).token
curl.exe --cacert $cert -i -s https://localhost:8443/api/m1/secure-service-data -H "Authorization: Bearer $token"

#    c) unieważnienie sesji -> ponowne wywołanie GET zwraca HTTP 401
curl.exe --cacert $cert -i -s -X DELETE https://localhost:8443/api/m1/session-token -H "Authorization: Bearer $token"
curl.exe --cacert $cert -i -s https://localhost:8443/api/m1/secure-service-data -H "Authorization: Bearer $token"

# 6. Ekstrakcja tokenu z zasobów APK narzędziem aapt2 z Android SDK
D:\AndroidSDK\build-tools\36.0.0\aapt2.exe dump resources C:\Users\Michal\AndroidOwaspTop10Lab\client\app\build\outputs\apk\vulnerable\debug\app-vulnerable-debug.apk | Select-String -Pattern "m1_backup_api_token" -Context 0,1
```
