# M03: Insecure Authentication/Authorization (Niezabezpieczone Uwierzytelnianie i Autoryzacja)

Dokumentacja laboratoryjna i opracowanie badawcze na potrzeby pracy magisterskiej.

---

## 1. Wprowadzenie teoretyczne i klasyfikacja OWASP

### 1.1. Definicja i ramy OWASP Mobile Top 10
Kategoria **M3: Insecure Authentication/Authorization** (według klasyfikacji **OWASP Mobile Top 10 2024**) obejmuje błędy w mechanizmach potwierdzania tożsamości użytkownika (*Authentication*) oraz w egzekwowaniu uprawnień dostępu do zasobów i operacji (*Authorization*). W aplikacjach mobilnych błędy te prowadzą zarówno do lokalnego ominięcia ekranów blokady/PIN-u na urządzeniu, jak i do nieuprawnionego dostępu do danych innych użytkowników lub funkcji administracyjnych w backendzie API.

W standardzie **OWASP MASVS** wymagania powiązane z tą kategorią ujęto w domenie **MASVS-AUTH**:
- **MASVS-AUTH-1:** Aplikacja używa bezpiecznych protokołów uwierzytelniania po stronie serwera, a tokeny sesji nie mogą być sfałszowane ani przewidziane.
- **MASVS-AUTH-2:** Lokalne uwierzytelnianie (PIN, biometria) jest kryptograficznie powiązane z bezpiecznym magazynem kluczy (**Android Keystore**), a nie opiera się na prostej instrukcji warunkowej możliwej do ominięcia w pamięci procesu.
- **MASVS-AUTH-3 / Kontrola dostępu:** Serwer weryfikuje zarówno tożsamość obiektu (**BOLA / IDOR**), jak i uprawnienia do funkcji (**RBAC / BFLA**) wyłącznie na podstawie sesji serwerowej.

### 1.2. Model zagrożeń i wektory ataku
1. **Lokalne ominięcie uwierzytelniania (Local Authentication Bypass):** Gdy kod PIN sprawdzany jest w kliencie prostym warunkiem `if (pin == "1234")` bez powiązania z kryptografią **Android Keystore** lub gdy stan zalogowania (`is_logged_in=true`, `session_role=admin`) przechowywany jest w jawnym pliku `SharedPreferences` (łatwym do podglądu w JADX-GUI lub modyfikacji na urządzeniu).
2. **Ominięcie ekranu logowania przez eksportowany komponent (`android:exported="true"`):** Gdy chroniona aktywność po zalogowaniu ([`M3ProtectedVaultActivity`](file:///C:/Users/Michal/AndroidOwaspTop10Lab/client/app/src/main/java/pl/polsl/owasplab/m3_auth/M3ProtectedVaultActivity.kt)) jest wyeksportowana w manifeście i nie weryfikuje w `onCreate()` kryptograficznej ważności sesji, można ją uruchomić bezpośrednio przez `adb shell am start` lub z innej aplikacji z całkowitym pominięciem logowania.
3. **Brak ochrony przed atakami Brute-Force:** Brak limitów błędnych logowań po stronie klienta i serwera umożliwia automatyczne zgadywanie haseł oraz krótkich kodów PIN.
4. **Broken Object Level Authorization (BOLA / IDOR):** Endpoint API weryfikuje jedynie ważność tokenu (fakt zalogowania), ale nie sprawdza, czy żądany obiekt (`doc_id`) należy do zalogowanego użytkownika. Zmiana identyfikatora `102` na `101` pozwala zwykłemu użytkownikowi odczytać poufne dokumenty administratora.
5. **Eskalacja uprawnień (Privilege Escalation / Broken Function Level Authorization):** Backend opiera decyzję o roli użytkownika na parametrach lub nagłówkach kontrolowanych przez klienta (np. `X-User-Role: admin`) zamiast na roli zapisanej w sesji serwerowej.

---

## 2. Architektura laboratorium i implementacja

Moduł M3 łączy aktywność [`M3AuthActivity`](file:///C:/Users/Michal/AndroidOwaspTop10Lab/client/app/src/main/java/pl/polsl/owasplab/m3_auth/M3AuthActivity.kt) (warianty `vulnerable` oraz `secure`) z dedykowanymi endpointami M3 w serwerze FastAPI ([`server/routers/m3_auth.py`](file:///C:/Users/Michal/AndroidOwaspTop10Lab/server/routers/m3_auth.py)).

```
                  +--------------------------------------------------+
                  |                M3AuthActivity (UI)               |
                  |                                                  |
                  |  [Pola] Użytkownik (janek), Hasło (janek123),    |
                  |         PIN lokalny (1234), ID dokumentu (101)   |
                  |                                                  |
                  |  [Akcje: 1. Zaloguj + PIN / 2. Dokument (BOLA) / |
                  |          3. Akcja Admin / 4. Audyt M3]           |
                  +--------------------------------------------------+
                                           │
                              Interfejs: AuthClient
                                           │
              ┌────────────────────────────┴────────────────────────────┐
              ▼                                                         ▼
+────────────────────────────────────+       +──────────────────────────────────────────────+
|    Wariant VULNERABLE (HTTP)       |       |    Wariant SECURE (HTTPS + Pinning)          |
|                                    |       |                                              |
| 1. Zaloguj + PIN:                  |       | 1. Zaloguj + PIN:                            |
|    - Jawny warunek pin == "1234"   |       |    - Solony skrót SHA-256 PIN + limit 3 prób |
|    - Logi PIN/token w Logcat       |       |    - POST /api/m3/secure/auth/login          |
|    - POST /api/m3/unsecure/auth/   |       |      z blokadą HTTP 429 po 3 błędach         |
|      login (brak limitu, słaby     |       |    - Losowy token pieczętowany kluczem       |
|      token m3_weak_janek_user_2026)|       |      AES-256-GCM w Android Keystore          |
|                                    |       |                                              |
| 2. Dokument (BOLA / IDOR):         |       | 2. Dokument (BOLA / IDOR):                   |
|    GET /api/m3/unsecure/documents/ |       |    GET /api/m3/secure/documents/101          |
|    101 -> HTTP 200 (odczyt cudzego |       |    -> HTTP 403 Forbidden (weryfikacja       |
|    dokumentu admina przez janka!)  |       |       właściciela doc.owner na serwerze)     |
|                                    |       |                                              |
| 3. Akcja Admin (EoP):              |       | 3. Akcja Admin (RBAC):                       |
|    POST /api/m3/unsecure/          |       |    POST /api/m3/secure/admin-action          |
|    admin-action + X-User-Role:admin|       |    -> HTTP 403 Forbidden (ignoruje nagłówek  |
|    -> HTTP 200 (eskalacja!)        |       |       klienta, sprawdza rolę z sesji)        |
+────────────────────────────────────+       +──────────────────────────────────────────────+
```

### 2.1. Konta i zasoby testowe w backendzie (`server/routers/m3_auth.py`)
- **Konta testowe:**
  - `janek` / `janek123` — zwykły użytkownik (rola `user`), właściciel dokumentu `#102`.
  - `admin` / `admin123` — administrator (rola `admin`), właściciel dokumentów `#101` (raport finansowy) oraz `#103` (rejestr kont uprzywilejowanych).
- **Endpointy (`tags=["M3 - Uwierzytelnianie i autoryzacja"]`):**
  1. `POST /api/m3/unsecure/auth/login` vs `POST /api/m3/secure/auth/login` (ochrona anty-brute-force: `HTTP 429` po 3 nieudanych próbach na 30 s, losowy token `secrets.token_urlsafe(32)`).
  2. `GET /api/m3/unsecure/documents/{doc_id}` vs `GET /api/m3/secure/documents/{doc_id}` (kontrola własności `doc["owner"] == session["username"]` lub `role == "admin"`).
  3. `POST /api/m3/unsecure/admin-action` vs `POST /api/m3/secure/admin-action` (podatne zaufanie do nagłówka `X-User-Role: admin` vs ścisłe RBAC po stronie serwera).

### 2.2. Wariant podatny (`vulnerable`)
Zaimplementowany w `VulnerableAuthClient` (`app/src/vulnerable/java/pl/polsl/owasplab/m3_auth/AuthClientFactory.kt`) oraz manifeście `app/src/vulnerable/AndroidManifest.xml`:
- **PIN zaszyty w kodzie i brak limitu prób (`loginWithPin`, linie 33, 48–64):**
  ```kotlin
  private const val HARDCODED_LOCAL_PIN = "1234"
  // ...
  Log.d(TAG, "Próba logowania M3: user=$username pin=$pin expectedPin=$HARDCODED_LOCAL_PIN")
  if (pin != HARDCODED_LOCAL_PIN) { ... }
  ```
- **Jawny zapis sesji (`prefs.edit`, linie 81–86):** Flaga `is_logged_in`, `session_token` oraz `session_role` zapisywane są otwartym tekstem w `m3_vuln_auth_prefs.xml` (`SharedPreferences`).
- **Eskalacja uprawnień po stronie klienta (`executeAdminAction`, linie 159–164):**
  ```kotlin
  .addHeader("X-User-Role", "admin") // honorowane przez podatny backend
  ```
- **Eksportowany ekran chroniony (`app/src/vulnerable/AndroidManifest.xml`, linie 13–17):** `M3ProtectedVaultActivity` ma `android:exported="true"`, a metoda `inspectVaultAccess()` (linie 227–258) dopuszcza dostęp mimo `is_logged_in=false`.

### 2.3. Wariant bezpieczny (`secure`)
Zaimplementowany w `SecureAuthClient` (`app/src/secure/java/pl/polsl/owasplab/m3_auth/AuthClientFactory.kt`) z użyciem `SecureOkHttpProvider` oraz manifestu `app/src/secure/AndroidManifest.xml`:
- **PIN weryfikowany solonym skrótem + lokalna blokada (`verifyLocalPinHash`, linie 101–125 i 347–353):** Po 3 błędnych próbach następuje 30-sekundowa blokada (`PIN_LOCKOUT_MS = 30_000L`).
- **Wiązanie tokenu z Android Keystore (`getOrCreateKeystoreKey` / `sealTokenWithKeystore`, linie 362–406):**
  ```kotlin
  val spec = KeyGenParameterSpec.Builder(
      KEYSTORE_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
  ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
   .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
   .setKeySize(256).build()
  ```
  Zaszyfrowany token i IV zapisywane są w `EncryptedSharedPreferences` (`m3_secure_auth_prefs`).
- **Ochrona komponentu (`app/src/secure/AndroidManifest.xml`, linie 13–16):** `android:exported="false"` oraz weryfikacja odszyfrowanego tokenu w `inspectVaultAccess()` (linie 250–282).
- **Pełna kontrola dostępu na serwerze:** Żądania BOLA (`#101`) i operacje administracyjne na koncie `janek` otrzymują `HTTP 403 Forbidden`.

### 2.4. Zestawienie miejsc w kodzie (porównanie `vulnerable` vs `secure`)

| Aspekt / Mechanizm | Wariant `vulnerable` | Wariant `secure` | Warstwa wspólna / Backend |
| :--- | :--- | :--- | :--- |
| **Ochrona ekranu `M3ProtectedVaultActivity`** | `app/src/vulnerable/AndroidManifest.xml` (linie 13–17): `android:exported="true"`; `AuthClientFactory.kt` (linie 227–258): otwiera bez sesji | `app/src/secure/AndroidManifest.xml` (linie 13–16): `android:exported="false"`; `AuthClientFactory.kt` (linie 250–282): wymaga `unsealTokenWithKeystore()` | `M3ProtectedVaultActivity.kt` (`app/src/main/.../m3_auth/M3ProtectedVaultActivity.kt`, `onCreate()` linie 22–77) |
| **Weryfikacja PIN i blokada brute-force** | `AuthClientFactory.kt` (`vulnerable`, linie 33, 48–64): `if (pin != "1234")` + `Log.d` | `AuthClientFactory.kt` (`secure`, linie 82–125, 347–353): solony skrót `SHA-256` + blokada 30 s po 3 próbach | `server/routers/m3_auth.py`: `/api/m3/unsecure/auth/login` (linie 86–111) vs `/api/m3/secure/auth/login` (`HTTP 429`, linie 114–158) |
| **Przechowywanie tokenu sesji** | `AuthClientFactory.kt` (`vulnerable`, linie 81–86): jawny plik `m3_vuln_auth_prefs.xml` | `AuthClientFactory.kt` (`secure`, linie 362–406): klucz `owasp_m3_session_aes_key` w **Android Keystore** + `EncryptedSharedPreferences` | Interfejs `AuthClient` (`app/src/main/.../m3_auth/AuthClient.kt`, linie 61–68) |
| **Autoryzacja obiektów (BOLA / IDOR)** | `AuthClientFactory.kt` (`vulnerable`, linie 115–150) -> `/api/m3/unsecure/documents/{doc_id}` | `AuthClientFactory.kt` (`secure`, linie 178–208) -> `/api/m3/secure/documents/{doc_id}` | `server/routers/m3_auth.py`: brak kontroli `owner` (linie 161–180) vs `doc["owner"] == session["username"]` (linie 183–208) |
| **Autoryzacja funkcji (EoP / RBAC)** | `AuthClientFactory.kt` (`vulnerable`, linie 152–192): nagłówek `X-User-Role: admin` | `AuthClientFactory.kt` (`secure`, linie 210–245): `X-User-Role` ignorowany przez serwer | `server/routers/m3_auth.py`: `effective_role = x_user_role or ...` (linie 211–235) vs `session["role"] != "admin"` (linie 238–259) |

---

## 3. Wykorzystane narzędzia badawcze i ich rola

| Narzędzie | Typ / Rola | Zastosowanie w module M3 |
| :--- | :--- | :--- |
| **Burp Suite / curl.exe** | Proxy / Klient HTTP | Manipulacja identyfikatorem `doc_id` (test BOLA/IDOR) oraz wstrzykiwanie nagłówka `X-User-Role: admin` (test EoP). |
| **JADX-GUI** | Dekompilator DEX | Odnalezienie zaszytego lokalnego kodu PIN (`HARDCODED_LOCAL_PIN = "1234"`) w klasie `VulnerableAuthClient`. |
| **ADB (`logcat`)** | Narzędzie diagnostyczne | Wykrycie logowania danych uwierzytelniających i tokenu pod tagiem `OWASP_M3`. |
| **Docker Engine** | Wirtualizacja backendu | Uruchomienie izolowanego API obsługującego sesje, blokadę HTTP 429 oraz reguły BOLA/RBAC. |

---

## 4. Procedura testowa i scenariusze laboratoryjne krok po kroku

### Krok 1: Uruchomienie backendu i instalacja wariantów
```powershell
cd C:\Users\Michal\AndroidOwaspTop10Lab\server
docker compose up -d --build

cd C:\Users\Michal\AndroidOwaspTop10Lab\client
.\gradlew.bat installVulnerableDebug installSecureDebug
```

---

### Krok 2: Scenariusz A – Ataki BOLA/IDOR i eskalacja uprawnień (`vulnerable`)
1. Uruchom aplikację **OWASP Vuln** i otwórz kafelek **M3: Insecure Authentication/Authorization**.
2. Zostaw domyślne dane zwykłego użytkownika: `janek` / `janek123`, PIN `1234`, ID dokumentu `101`.
3. Kliknij **1. Zaloguj + PIN**:
   - **Obserwacja:** Zalogowano jako `janek` z rolą `user`. Serwer wydał przewidywalny token `m3_weak_janek_user_2026`.
4. **Test BOLA / IDOR — kliknij `2. Dokument (BOLA)`:**
   - **Obserwacja:** Mimo że konto `janek` ma rolę `user` i jest właścicielem wyłącznie dokumentu `#102`, serwer zwraca **`HTTP 200`** i treść poufnego raportu zarządu (`#101`, właściciel `admin`).
   - Zmień ID na `103` i powtórz — dostęp również zostanie przyznany.
5. **Test eskalacji uprawnień — kliknij `3. Akcja Admin`:**
   - **Obserwacja:** Klient wysłał nagłówek `X-User-Role: admin`, a serwer bezkrytycznie przyznał dostęp administracyjny (`HTTP 200`, `ESKALACJA UPRAWNIEŃ!`) mimo roli `user`.
5. **Test czysto mobilnego bypassu ekranu logowania (`5. Panel chroniony` / `adb shell am start`):**
   - Bez logowania kliknij **5. Panel chroniony (Bypass / Sejf)** — UI blokuje wejście (`is_logged_in=false`), ale podaje polecenie `adb` do bezpośredniego wywołania wyeksportowanej aktywności:
     ```powershell
     adb shell am start -n pl.polsl.owasplab.vulnerable/pl.polsl.owasplab.m3_auth.M3ProtectedVaultActivity
     ```
   - **Obserwacja:** `M3ProtectedVaultActivity` ma w [manifeście wariantu vulnerable](file:///C:/Users/Michal/AndroidOwaspTop10Lab/client/app/src/vulnerable/AndroidManifest.xml) ustawione `android:exported="true"` i nie weryfikuje tokenu w `onCreate()` — chroniony panel otwiera się mimo braku logowania (`BYPASS M3!`).
6. **Podgląd logów w `Logcat`:**
   ```powershell
   adb logcat -s OWASP_M3
   ```

---

### Krok 3: Scenariusz B – Blokada brute-force, BOLA, RBAC i ochrona komponentu w wariancie `secure`
1. Uruchom aplikację **OWASP Sec** i otwórz moduł **M3: Insecure Authentication/Authorization**.
   *(Jeśli na emulatorze jest ustawione proxy Burp Suite, wyłącz je w ustawieniach Wi-Fi na czas testu połączeń HTTPS z Certificate Pinningiem).*
2. **Test ochrony przed bypassem komponentu przez ADB:**
   ```powershell
   adb shell am start -n pl.polsl.owasplab.secure/pl.polsl.owasplab.m3_auth.M3ProtectedVaultActivity
   ```
   - **Obserwacja:** System Android natychmiast odrzuca uruchomienie błędem **`java.lang.SecurityException: Permission Denial`** (`android:exported="false"` w [manifeście secure](file:///C:/Users/Michal/AndroidOwaspTop10Lab/client/app/src/secure/AndroidManifest.xml)). Ponadto kliknięcie **5. Panel chroniony** przed zalogowaniem odrzuca dostęp z powodu braku ważnego tokenu odszyfrowanego z **Android Keystore**.
3. **Test ochrony przed brute-force PIN-u:**
   - Wpisz błędny PIN (np. `0000`) i kliknij 3 razy **1. Zaloguj + PIN**.
   - **Obserwacja:** Przy 3. próbie aplikacja uruchamia lokalną blokadę na 30 s. (Analogicznie 3 błędne próby hasła z poprawnym PIN-em powodują blokadę serwerową `HTTP 429 Too Many Requests`).
4. **Logowanie jako `janek` i weryfikacja obrony przed BOLA/EoP:**
   - Wpisz poprawny PIN `1234` oraz `janek` / `janek123` i kliknij **1. Zaloguj + PIN** -> **`HTTP 200`**, token zaszyfrowany kluczem w **Android Keystore**.
   - Kliknij **2. Dokument (BOLA)** dla `ID = 101` -> **`HTTP 403 Forbidden`** (`BOLA zablokowane`). Zmień `ID` na `102` i kliknij ponownie -> **`HTTP 200`** (własny dokument `janek`).
   - Kliknij **3. Akcja Admin** -> **`HTTP 403 Forbidden`** (`nagłówek X-User-Role='admin' zignorowany`).
5. **Weryfikacja poprawnej roli `admin`:**
   - Zaloguj się kontem `admin` / `admin123` (PIN `1234`) -> odczyt dokumentu `#101`, **3. Akcja Admin** oraz **5. Panel chroniony** zwracają poprawny dostęp.

---

### Krok 4: Scenariusz C – Manipulacja nagłówkami i ID obiektów w Burp Suite
Aby zademonstrować, że napastnik nie potrzebuje modyfikować aplikacji APK do zmiany nagłówków ani identyfikatorów:
1. Skonfiguruj proxy na emulatorze (`10.0.2.2:8080`, tak jak w module M5) oraz uruchom **Burp Suite** (`Proxy -> Intercept -> Intercept is on`).
2. W aplikacji **OWASP Vuln** zaloguj się jako zwykły użytkownik `janek` / `janek123`.
3. **Manipulacja nagłówkiem `X-User-Role` (EoP):**
   - Kliknij **3. Akcja Admin**, przechwytuj żądanie `POST /api/m3/unsecure/admin-action`, wyślij je do **Repeatera** (`Ctrl+R`) i przetestuj zmianę nagłówka:
     - `X-User-Role: user` -> odpowiedź **`HTTP 403 Forbidden`**.
     - `X-User-Role: admin` -> odpowiedź **`HTTP 200 OK`** (`ESKALACJA UPRAWNIEŃ!`), mimo że token `Bearer m3_weak_janek_user_2026` należy do zwykłego użytkownika.
4. **Manipulacja identyfikatorem `doc_id` (BOLA/IDOR):**
   - Kliknij **2. Dokument (BOLA)** przy wartości `102`, prześlij żądanie `GET /api/m3/unsecure/documents/102` do **Repeatera** i zmień ścieżkę na `/api/m3/unsecure/documents/101` lub `/103` -> serwer zwróci poufne dokumenty administratora.
5. **Porównanie z wariantem `secure`:**
   - Po skierowaniu żądań z **Repeatera** lub wyłączeniu proxy i uruchomieniu wariantu `secure`, połączenie HTTPS jest dodatkowo chronione przez **Certificate Pinning**, a serwerowy endpoint `/api/m3/secure/admin-action` całkowicie ignoruje nagłówek `X-User-Role: admin`.

---

## 5. Wyniki eksperymentów i analiza porównawcza

| Cecha / Mechanizm | Wariant `vulnerable` | Wariant `secure` | Wymóg OWASP MASVS |
| :--- | :--- | :--- | :--- |
| **Lokalna weryfikacja PIN** | Warunek `pin == "1234"` w jawnym tekście | Solony skrót SHA-256 + blokada po 3 próbach | MASVS-AUTH-2 |
| **Ochrona chronionego ekranu (Activity)** | `android:exported="true"` i brak kontroli w `onCreate()` (bypass przez ADB) | `android:exported="false"` + weryfikacja tokenu z Keystore w `onCreate()` | MASVS-AUTH-1 / PLATFORM-1 |
| **Przechowywanie tokenu i flagi sesji** | Jawny plik `SharedPreferences` (`is_logged_in`, `session_role`) | Szyfrowanie AES-256-GCM (**Android Keystore**) + `EncryptedSharedPreferences` | MASVS-STORAGE-1 |
| **Ochrona przed Brute-Force** | Brak limitu po stronie klienta i serwera | Limit 3 prób (lokalnie + serwerowe `HTTP 429`) | MASVS-AUTH-1 |
| **Struktura tokenu sesyjnego** | Deterministyczna (`m3_weak_janek_user_2026`) | Kryptograficznie losowa (`secrets.token_urlsafe(32)`) | MASVS-AUTH-1 |
| **Autoryzacja obiektów (BOLA/IDOR)** | Brak weryfikacji właściciela (`HTTP 200` dla `#101`) | Ścisła kontrola `doc.owner` (`HTTP 403` dla cudzych zasobów) | MASVS-AUTH-1 |
| **Autoryzacja funkcji (RBAC / EoP)** | Zaufanie do nagłówka `X-User-Role: admin` | Rola pobierana wyłącznie z sesji serwerowej (`HTTP 403`) | MASVS-AUTH-1 |

---

## 6. Środki zaradcze (Remediation & Defense in Depth)

1. **Autoryzacja zawsze po stronie serwera (Zero zaufania do klienta):**
   Każdy endpoint API musi weryfikować zarówno własność zasobu (**BOLA/IDOR**), jak i rolę użytkownika (**RBAC/BFLA**) na podstawie kryptograficznie zweryfikowanego tokenu lub sesji serwerowej — nigdy na podstawie nagłówków czy flag przesyłanych przez aplikację mobilną.
2. **Wiązanie lokalnego uwierzytelniania z Android Keystore:**
   W aplikacjach produkcyjnych odblokowanie PIN-em lub biometrią (`BiometricPrompt` z `CryptoObject`) powinno być powiązane z kluczem w sprzętowym module **Android Keystore** (`setUserAuthenticationRequired(true)`), tak aby ominięcie instrukcji warunkowej po stronie klienta nie pozwalało na odszyfrowanie tokenu sesyjnego.
3. **Ograniczanie prób logowania i silne tokeny:**
   Należy stosować nieprzewidywalne tokeny o wysokiej entropii (lub podpisane JWT z krótkim TTL) oraz mechanizmy *rate-limitingu* (`HTTP 429 Retry-After`) chroniące przed atakami słownikowymi i *credential stuffing*.

---

## 7. Wnioski do pracy magisterskiej

1. **Uwierzytelnienie to nie autoryzacja:** Poprawne zalogowanie się użytkownika `janek` nie chroni przed wyciekiem danych innych użytkowników (`#101`), jeśli backend pomija weryfikację własności zasobu na poziomie obiektu (**BOLA/IDOR**).
2. **Iluzja bezpieczeństwa po stronie klienta:** Walidacja PIN-u prostą instrukcją warunkową oraz opieranie uprawnień na nagłówkach HTTP (`X-User-Role`) dają się trywialnie ominąć poprzez analizę statyczną lub modyfikację ruchu w proxy.
3. **Skuteczność podejścia dwuwarstwowego:** Połączenie wiązania sekretów z **Android Keystore** po stronie urządzenia oraz ścisłego **RBAC/BOLA** i ochrony `HTTP 429` po stronie serwera eliminuje zarówno ataki lokalne, jak i zdalne nadużycia API.

---

## 8. Ściąga poleceń do szybkiego kopiowania (PowerShell)

```powershell
# 1. Start / przebudowa backendu API z endpointami M3
cd C:\Users\Michal\AndroidOwaspTop10Lab\server
docker compose up -d --build

# 2. Budowa i instalacja obu wariantów na emulatorze
cd C:\Users\Michal\AndroidOwaspTop10Lab\client
.\gradlew.bat installVulnerableDebug installSecureDebug

# 3. Podgląd wycieku PIN-u i tokenu w Logcat (wariant vulnerable)
adb logcat -s OWASP_M3

# 4. Odtworzenie ataku BOLA/IDOR oraz EoP poza aplikacją (wariant vulnerable)
$tok = (Invoke-RestMethod -Method Post -Uri http://localhost:8000/api/m3/unsecure/auth/login -ContentType "application/json" -Body '{"username":"janek","password":"janek123"}').token
Invoke-RestMethod -Uri http://localhost:8000/api/m3/unsecure/documents/101 -Headers @{Authorization="Bearer $tok"}
Invoke-RestMethod -Method Post -Uri http://localhost:8000/api/m3/unsecure/admin-action -Headers @{Authorization="Bearer $tok"; "X-User-Role"="admin"} -ContentType "application/json" -Body '{"action":"export_audit_logs"}'

# 5. Test obejścia ekranu logowania przez ADB (vulnerable -> otwiera panel, secure -> SecurityException)
adb shell am start -n pl.polsl.owasplab.vulnerable/pl.polsl.owasplab.m3_auth.M3ProtectedVaultActivity
adb shell am start -n pl.polsl.owasplab.secure/pl.polsl.owasplab.m3_auth.M3ProtectedVaultActivity

# 6. Weryfikacja ochrony BOLA i RBAC przez HTTPS (wariant secure -> oczekiwane HTTP 403)
$cert = "C:\Users\Michal\AndroidOwaspTop10Lab\server\certs\cert.pem"
$sec = (curl.exe --cacert $cert -s -X POST https://localhost:8443/api/m3/secure/auth/login -H "Content-Type: application/json" -d '{\"username\":\"janek\",\"password\":\"janek123\"}' | ConvertFrom-Json).token
curl.exe --cacert $cert -i -s https://localhost:8443/api/m3/secure/documents/101 -H "Authorization: Bearer $sec"
curl.exe --cacert $cert -i -s -X POST https://localhost:8443/api/m3/secure/admin-action -H "Authorization: Bearer $sec" -H "X-User-Role: admin" -H "Content-Type: application/json" -d '{\"action\":\"export_audit_logs\"}'
```
