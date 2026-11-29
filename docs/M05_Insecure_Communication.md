# M05: Insecure Communication (Niezabezpieczona Komunikacja)

Dokumentacja laboratoryjna i opracowanie badawcze na potrzeby pracy magisterskiej.

---

## 1. Wprowadzenie teoretyczne i klasyfikacja OWASP

### 1.1. Definicja i ramy OWASP Mobile Top 10
Kategoria **M5: Insecure Communication** (według klasyfikacji **OWASP Mobile Top 10 2024**) obejmuje podatności wynikające z przesyłania wrażliwych danych przez nieszyfrowane kanały transmisyjne (np. czysty protokół `HTTP`) lub przez niepoprawnie skonfigurowane kanały szyfrowane (brak walidacji łańcucha certyfikatów X.509, akceptowanie dowolnych certyfikatów z magazynu użytkownika, brak *Certificate Pinningu*).

W standardzie **OWASP MASVS (Mobile Application Security Verification Standard)** wymagania powiązane z tym obszarem ujęto w domenie **MASVS-NETWORK**:
- **MASVS-NETWORK-1:** Aplikacja szyfruje całą komunikację sieciową za pomocą protokołu TLS z bezpiecznymi parametrami (brak ruchu *Cleartext*).
- **MASVS-NETWORK-2:** Aplikacja rygorystycznie weryfikuje tożsamość serwera docelowego oraz certyfikat TLS, a w środowiskach wymagających ochrony przed złośliwym CA stosuje mechanizmy przypinania certyfikatów lub kluczy publicznych (*Certificate Pinning* / *Public Key Pinning*).

### 1.2. Model zagrożeń i wektory ataku
Niezabezpieczona komunikacja naraża aplikację mobilną na pasywny podsłuch ruchu (**Network Sniffing**) oraz aktywne ataki typu **Man-in-the-Middle (MitM)**:
1. **Zagrożone sieci bezprzewodowe (Rogue Wi-Fi / Evil Twin):** Atakujący podstawia fałszywy punkt dostępowy i rejestruje nieszyfrowany ruch sieciowy urządzeń podłączonych do sieci.
2. **Przekierowanie ruchu w sieci lokalnej (ARP / DNS Spoofing):** Napastnik przekierowuje pakiety pomiędzy telefonem a bramą sieciową przez własną stację roboczą.
3. **Instalacja obcego certyfikatu CA (Rogue CA / Proxy MitM):** W przypadku braku *Certificate Pinningu*, zainstalowanie certyfikatu proxy (np. PortSwigger CA w Burp Suite lub złośliwego profilu MDM) pozwala na deszyfrowanie ruchu HTTPS w locie oraz modyfikację żądań (*Request Tampering*) i odpowiedzi (*Response Tampering*).

Konsekwencją udanego ataku jest kradzież haseł i tokenów sesyjnych (`Bearer`), ujawnienie danych osobowych (PII) oraz manipulacja logiką biznesową poprzez modyfikację komunikatów HTTP/JSON.

---

## 2. Architektura laboratorium i implementacja

Moduł M5 łączy warstwę kliencką Android (`M5CommunicationActivity` w wariantach `vulnerable` oraz `secure`) z lokalnym serwerem FastAPI (`server/routers/m5_communication.py` + `server/main.py`) uruchomionym równolegle na porcie HTTP (`8000`) i HTTPS (`8443`) za pośrednictwem przekierowania `adb reverse`.

```
                  +--------------------------------------------------+
                  |           M5CommunicationActivity (UI)           |
                  |                                                  |
                  |  [Pola wejściowe]                                |
                  |    - Użytkownik (domyślnie: admin)               |
                  |    - Hasło do przechwycenia (domyślnie: admin123)|
                  |    - Switch: Certificate Pinning (tylko secure)  |
                  |                                                  |
                  |  [Akcje: 1. Ping (/health) / 2. Zaloguj (/login) /  |
                  |          3. Konto (/account) / 4. Audyt M5]        |
                  +--------------------------------------------------+
                                           │
                             Interfejs: NetworkClient
                                           │
              ┌────────────────────────────┴────────────────────────────┐
              ▼                                                         ▼
+────────────────────────────────────+       +──────────────────────────────────────────────+
|    Wariant VULNERABLE (HTTP)       |       |    Wariant SECURE (HTTPS + Pinning)          |
|                                    |       |                                              |
| 1. AndroidManifest.xml:            |       | 1. AndroidManifest.xml:                      |
|    usesCleartextTraffic="true"     |       |    usesCleartextTraffic="false"              |
|    network_security_config:        |       |    network_security_config:                  |
|    cleartextTrafficPermitted=true  |       |    cleartextTrafficPermitted=false           |
|                                    |       |    (+ user CA tylko w <debug-overrides>)     |
| 2. Transport sieciowy:             |       |                                              |
|    BASE_URL = http://localhost:8000|       | 2. Transport sieciowy:                       |
|    Domyślny OkHttpClient           |       |    BASE_URL = https://localhost:8443         |
|                                    |       |    SecureOkHttpProvider (TLS + Pinning)      |
| 3. Podatność:                      |       |                                              |
|    Jawne dane logowania, token     |       | 3. Przełącznik badawczy (tylko debug):       |
|    Bearer i PII w Wireshark/Burp   |       |    - Pinning ON: blokuje Burp Suite (MitM)   |
|    (podatne na Request/Response    |       |    - Pinning OFF: inspekcja HTTPS przez      |
|    Tampering)                      |       |      <debug-overrides> w Burp Suite          |
+────────────────────────────────────+       +──────────────────────────────────────────────+
```

### 2.1. Endpointy backendu (`server/routers/m5_communication.py` i `server/main.py`)
Serwer FastAPI wystawia w grupie `M5 - Komunikacja` następujące punkty końcowe (dostępne jednocześnie na `http://localhost:8000` oraz `https://localhost:8443`):
1. **`GET /api/health`:** Sprawdza dostępność backendu i zwraca `{"status": "ok"}`.
2. **`POST /api/m5/auth/login`:** Weryfikuje dane (`admin` / `admin123`) i zwraca token `jwt_lab_test_token_1234567890`.
3. **`GET /api/m5/user/account`:** Wymaga nagłówka `Authorization: Bearer <token>` i zwraca wrażliwe dane konta (właściciel, PESEL, numer rachunku, saldo).

### 2.2. Wariant podatny (`vulnerable`)
Zaimplementowany w klasie `VulnerableNetworkClient` (`app/src/vulnerable/java/pl/polsl/owasplab/m5_communication/NetworkClientFactory.kt`) oraz plikach konfiguracyjnych wariantu `vulnerable`:
- **Dopuszczenie ruchu jawnego (`app/src/vulnerable/AndroidManifest.xml` i `network_security_config.xml`):**
  ```xml
  <application
      android:networkSecurityConfig="@xml/network_security_config"
      android:usesCleartextTraffic="true" />
  ```
  W konfiguracji `build.gradle.kts` ustawiono `BASE_URL = "http://localhost:8000"`, co wyłącza domyślną od Androida 9 (API 28) ochronę przed ruchem HTTP.
- **Domyślny klient `OkHttpClient`:** Wysyła poświadczenia JSON oraz nagłówek `Authorization: Bearer` otwartym tekstem.

### 2.3. Wariant bezpieczny (`secure`)
Zaimplementowany w klasie `SecureNetworkClient` (`app/src/secure/java/pl/polsl/owasplab/m5_communication/NetworkClientFactory.kt`) oraz `SecureOkHttpProvider` (`app/src/secure/java/pl/polsl/owasplab/utils/SecureOkHttpProvider.kt`):
- **Blokada Cleartext (`app/src/secure/AndroidManifest.xml`):** `android:usesCleartextTraffic="false"` oraz `BASE_URL = "https://localhost:8443"`.
- **Restrykcyjny `app/src/secure/res/xml/network_security_config.xml`:**
  ```xml
  <network-security-config>
      <base-config cleartextTrafficPermitted="false" />
      <debug-overrides>
          <trust-anchors>
              <certificates src="user" />
              <certificates src="system" />
          </trust-anchors>
      </debug-overrides>
      <domain-config cleartextTrafficPermitted="false">
          <domain includeSubdomains="false">127.0.0.1</domain>
          <domain includeSubdomains="false">localhost</domain>
          <trust-anchors>
              <certificates src="@raw/server_cert" />
              <certificates src="system" />
          </trust-anchors>
      </domain-config>
  </network-security-config>
  ```
- **Własny `TrustManager` + `CertificatePinner` (`SecureOkHttpProvider`):** Domyślnie (`isPinningEnabled = true`) aplikacja ładuje dedykowany `KeyStore` z `@raw/server_cert` i przypina skrót SHA-256 certyfikatu dla hostów `127.0.0.1`, `localhost` i `10.0.2.2`.
- **Przełącznik laboratoryjny `switchPinning` (widoczny wyłącznie przy `BuildConfig.DEBUG`):** Odznaczenie przełącznika w UI (`M5CommunicationActivity.kt`, linie 34–54) przełącza klienta na standardowy `OkHttpClient` (`burpInspectionClient`), który w buildzie `debug` respektuje `<debug-overrides>` (`<certificates src="user" />`), pozwalając na kontrolowaną inspekcję HTTPS w Burp Suite bez rekompilacji APK (w buildzie `release` przełącznik jest ukryty, a `<debug-overrides>` jest ignorowane przez system Android).

### 2.4. Zestawienie miejsc w kodzie (porównanie `vulnerable` vs `secure`)

| Aspekt / Mechanizm | Wariant `vulnerable` | Wariant `secure` | Warstwa wspólna / Backend |
| :--- | :--- | :--- | :--- |
| **Adres API i przekierowanie portów** | `client/app/build.gradle.kts` (linie 31–36): `BASE_URL = "http://localhost:8000"` + zadanie `setupAdbReverseHttp` (linie 91–97) | `client/app/build.gradle.kts` (linie 37–43): `BASE_URL = "https://localhost:8443"` + zadanie `setupAdbReverseHttps` (linie 100–106) | `server/routers/m5_communication.py`: `/api/m5/auth/login` (linie 11–25), `/api/m5/user/account` (linie 28–57); `server/main.py`: `/api/health` (linie 18–26) |
| **Flaga `usesCleartextTraffic`** | `app/src/vulnerable/AndroidManifest.xml` (linia 10): `android:usesCleartextTraffic="true"` | `app/src/secure/AndroidManifest.xml` (linia 10): `android:usesCleartextTraffic="false"` | — |
| **Polityka certyfikatów (`network_security_config`)** | `app/src/vulnerable/res/xml/network_security_config.xml` (linie 1–13): `cleartextTrafficPermitted="true"` + stałe zaufanie do `user` CA | `app/src/secure/res/xml/network_security_config.xml` (linie 1–19): `cleartextTrafficPermitted="false"`, `user` CA wyłącznie w `<debug-overrides>`, `@raw/server_cert` w `<domain-config>` | Certyfikat serwera w `app/src/secure/res/raw/server_cert.pem` oraz `server/certs/cert.pem` |
| **Konfiguracja `OkHttpClient`, Pinning i Audyt** | `app/src/vulnerable/.../NetworkClientFactory.kt` (linie 14–56): domyślny `OkHttpClient.Builder().build()` + `auditCommunicationSecurity()` | `app/src/secure/.../NetworkClientFactory.kt` (linie 18–92) oraz `SecureOkHttpProvider.kt` (linie 14–48): własny `KeyStore` + `TrustManager` + `CertificatePinner` (SHA-256) + `auditCommunicationSecurity()` | `BaseOkHttpNetworkClient` (`app/src/main/.../m5_communication/NetworkClient.kt`, linie 43–88) oraz `M5CommunicationActivity.kt` (`switchPinning` linie 34–54, `btnAudit` linie 160–186) |

---

## 3. Wykorzystane narzędzia badawcze i ich rola

| Narzędzie | Typ / Rola | Zastosowanie w module M5 |
| :--- | :--- | :--- |
| **Wireshark** | Pasywny sniffer pakietów | Analiza surowego ruchu sieciowego na interfejsie loopback (`Npcap Loopback Adapter`): odczyt jawnych ramek HTTP (`tcp.port == 8000`) i weryfikacja szyfrogramu TLS (`tcp.port == 8443`). |
| **Burp Suite Community** | Aktywne proxy MitM | Przechwytywanie, inspekcja oraz modyfikacja żądań i odpowiedzi w locie (*Intercept: Request / Response Tampering*). |
| **ADB (`adb reverse`)** | Narzędzie komunikacji Android | Tunelowanie portów `tcp:8000` (HTTP) i `tcp:8443` (HTTPS) między emulatorem a kontenerami na hoście. |
| **Docker Engine** | Wirtualizacja kontenerowa | Równoległe uruchomienie backendu API w wariancie HTTP (`:8000`) oraz HTTPS (`:8443`). |

---

## 4. Procedura testowa i scenariusze laboratoryjne krok po kroku

### Krok 1: Uruchomienie backendu i instalacja wariantów APK
1. Uruchom oba kontenery serwera (HTTP `:8000` i HTTPS `:8443`):
   ```powershell
   cd C:\Users\Michal\AndroidOwaspTop10Lab\server
   docker compose up -d --build
   ```
2. Zbuduj i zainstaluj oba warianty na emulatorze (Gradle automatycznie wykona `adb reverse` dla obu portów):
   ```powershell
   cd C:\Users\Michal\AndroidOwaspTop10Lab\client
   .\gradlew.bat installVulnerableDebug installSecureDebug
   ```

---

### Krok 2: Scenariusz A – Audyt M5 oraz pasywny podsłuch HTTP w Wireshark (`vulnerable`)
1. W aplikacji **OWASP Vuln** otwórz kafelek **M5: Insecure Communication** i kliknij **4. Audyt M5**, aby zweryfikować aktywne parametry (`BASE_URL = http://localhost:8000`, `NetworkSecurityPolicy` pozwalające na Cleartext, brak `CertificatePinner` i zaufanie do `user` CA).
2. Uruchom **Wireshark**, wybierz interfejs **Adapter for loopback traffic capture** i ustaw filtr:
   ```text
   tcp.port == 8000
   ```
3. Zostaw `admin` / `admin123` (lub wpisz własne poświadczenia testowe) i kliknij **2. Zaloguj (/login)**, a następnie **3. Konto (/account)**.
4. **Obserwacja:** W Wiresharku kliknij pakiet `POST /api/m5/auth/login` prawym przyciskiem myszy i wybierz **Follow -> TCP Stream**:
   ```http
   POST /api/m5/auth/login HTTP/1.1
   Host: localhost:8000
   Content-Type: application/json; charset=UTF-8

   {"username":"admin","password":"admin123"}
   ```
   Zarówno login i hasło, jak i zwrócony token `jwt_lab_test_token_1234567890`, nagłówek `Authorization: Bearer` oraz dane konta (PESEL, numer rachunku) są przesyłane czystym tekstem.

---

### Krok 3: Scenariusz B – Aktywne proxy MitM i manipulacja ruchem w Burp Suite (`Intercept`)
1. W **Burp Suite** sprawdź, czy listener proxy nasłuchuje na `*:8080`, a w emulatorze ustaw ręczne proxy Wi-Fi na `10.0.2.2:8080`.
   *(Dla testów HTTPS w Kroku 4 zainstaluj wcześniej certyfikat CA Burpa `cacert.cer` w ustawieniach Androida: `Encryption & credentials -> Install a certificate -> CA certificate`).*
2. **Modyfikacja żądania w locie (*Request Tampering*):**
   - Włącz **Proxy -> Intercept -> Intercept is on**.
   - W aplikacji **OWASP Vuln** wpisz np. `jan_kowalski` / `Haslo123` i kliknij **2. Zaloguj (/login)**.
   - W zatrzymanym żądaniu `POST /api/m5/auth/login` zmień w Burpie ciało JSON na `{"username":"admin","password":"admin123"}` i kliknij **Forward**.
   - **Obserwacja:** Serwer zwraca `HTTP 200` i token konta `admin` mimo innych danych wpisanych na ekranie telefonu.
3. **Modyfikacja odpowiedzi w locie (*Response Tampering*):**
   - Wpisz błędne hasło, kliknij **2. Zaloguj (/login)**, na zatrzymanym żądaniu wybierz **Do intercept -> Response to this request** i kliknij **Forward**.
   - Zmień odpowiedź `HTTP/1.1 401 Unauthorized` na `HTTP/1.1 200 OK` z treścią `{"status":"Sukces","token":"sfalszowany_token_jwt","wiadomość":"Zalogowano pomyślnie."}` i kliknij **Forward**.
   - **Obserwacja:** Interfejs aplikacji wyświetla sukces (`HTTP 200`), co dowodzi, że logika kliencka bezkrytycznie ufa odpowiedzi z sieci (dopiero wywołanie **3. Konto (/account)** zostanie odrzucone przez backend kodem `HTTP 401`).

---

### Krok 4: Scenariusz C – Weryfikacja TLS, Certificate Pinningu i Audytu M5 w wariancie `secure`
1. Zmień filtr w **Wiresharku** na:
   ```text
   tcp.port == 8443
   ```
2. Uruchom aplikację **OWASP Sec** (`pl.polsl.owasplab.secure`), przejdź do modułu **M5: Insecure Communication** i kliknij **4. Audyt M5**, aby odczytać aktywny skrót SHA-256 certyfikatu serwera (`@raw/server_cert`) oraz potwierdzić blokadę Cleartext w `NetworkSecurityPolicy`.
3. **Test 1 — Aktywny Certificate Pinning (przełącznik włączony, z proxy Burp Suite):**
   - Przy włączonym proxy `10.0.2.2:8080` kliknij **1. Ping (/health)** lub **2. Zaloguj (/login)**.
   - **Obserwacja:** Połączenie zostaje natychmiast przerwane po stronie klienta (`SSLHandshakeException` / `SSLPeerUnverifiedException`), ponieważ certyfikat przedstawiony przez proxy Burp Suite nie pasuje do przypiętego skrótu SHA-256 certyfikatu serwera.
4. **Test 2 — Inspekcja TLS bez proxy (pasywny podsłuch):**
   - Wyłącz proxy w emulatorze i kliknij **2. Zaloguj (/login)** oraz **3. Konto (/account)**.
   - **Obserwacja:** Aplikacja loguje się poprawnie (`HTTP 200`), natomiast Wireshark rejestruje wyłącznie negocjację TLS 1.3 oraz nieczytelne pakiety `Encrypted Application Data`.
5. **Test 3 — Tryb inspekcji debugowej (`switchPinning` wyłączony):**
   - Włącz z powrotem proxy Burp Suite (`10.0.2.2:8080`), odznacz przełącznik **Certificate Pinning (blokuje Burp Suite)** i wyślij żądanie (możesz też kliknąć **4. Audyt M5**, aby zobaczyć zmianę statusu pinningu na `TRYB BADAWCZY (PINNING OFF)`).
   - **Obserwacja:** Dzięki sekcji `<debug-overrides>` w wariancie `debug`, odszyfrowane żądania HTTPS pojawiają się w **Burp Suite -> Proxy -> HTTP history**.

> **Ważne rozróżnienie badawcze (Wireshark vs Burp Suite):** Wireshark jest *snifferem pasywnym* — nie posiada kluczy sesyjnych TLS, dlatego widzi wyłącznie zaszyfrowany ruch (`Encrypted Application Data`), co odpowiada perspektywie atakującego w publicznej sieci Wi-Fi. Burp Suite jest *aktywnym proxy MitM*, które terminuje TLS przy użyciu zainstalowanego w systemie certyfikatu PortSwigger CA — dlatego dopiero **Certificate Pinning** (lub szyfrowanie payloadu w warstwie aplikacji) skutecznie blokuje ten wektor.

---

## 5. Wyniki eksperymentów i analiza porównawcza

| Cecha / Mechanizm | Wariant `vulnerable` | Wariant `secure` | Wymóg OWASP MASVS |
| :--- | :--- | :--- | :--- |
| **Protokół transportowy** | `HTTP` (port `8000`) | `HTTPS / TLS 1.3` (port `8443`) | MASVS-NETWORK-1 |
| **Flaga `usesCleartextTraffic`** | `true` | `false` | MASVS-NETWORK-1 |
| **Network Security Config** | `cleartextTrafficPermitted="true"` | Restrykcyjny (`false`, `user CA` tylko w `debug-overrides`) | MASVS-NETWORK-1 / 2 |
| **Odporność na podsłuch (Wireshark)** | **Brak** (hasła, token i PII jawnym tekstem) | **Pełna** (zaszyfrowane rekordy `Application Data`) | MASVS-NETWORK-1 |
| **Odporność na MitM (Burp Suite)** | **Brak** (100% ruchu przechwytywane i modyfikowane) | **Wysoka** (blokada przez `CertificatePinner` i własny `TrustManager`) | MASVS-NETWORK-2 |
| **Weryfikacja tożsamości serwera** | Brak TLS | Własny `KeyStore` (`@raw/server_cert`) + Pinning SHA-256 | MASVS-NETWORK-2 |

---

## 6. Środki zaradcze (Remediation & Defense in Depth)

1. **Bezwzględna blokada ruchu Cleartext:**
   W pliku `AndroidManifest.xml` należy wymusić `android:usesCleartextTraffic="false"` oraz zdefiniować `network_security_config.xml` z `<base-config cleartextTrafficPermitted="false" />`. Certyfikaty użytkownika (`<certificates src="user" />`) mogą znajdować się wyłącznie w sekcji `<debug-overrides>`, która jest automatycznie ignorowana w kompilacjach `release`.
2. **Implementacja Certificate / Public Key Pinning (SPKI):**
   Przypinanie skrótu SHA-256 klucza publicznego serwera (z co najmniej jednym kluczem zapasowym na potrzeby rotacji certyfikatów) w `OkHttpClient` (`CertificatePinner`) chroni przed atakami z użyciem skompromitowanych lub podstawionych urzędów CA.
3. **Nowoczesne wersje i zestawy szyfrów TLS:**
   Należy wymuszać protokół **TLS 1.2 / TLS 1.3** z algorytmami zapewniającymi utajnianie z wyprzedzeniem (*Perfect Forward Secrecy*, np. ECDHE).
4. **Obrona w głąb po stronie backendu (na wypadek obejścia pinningu np. na urządzeniu z rootem):**
   Ponieważ kontrola sieci po stronie klienta może zostać osłabiona na zrootowanym urządzeniu, kluczowe operacje powinny dodatkowo opierać się na weryfikacji uprawnień po stronie serwera (**Zero Trust Client**), a w systemach wysokiego ryzyka (np. bankowość) — na podpisywaniu zapytań (**HMAC + Timestamp + Nonce** przeciw *Request Tampering* i *Replay Attack*), dwustronnym TLS (**mTLS** z kluczem w **Android Keystore**) oraz atestacji **Google Play Integrity API**.

---

## 7. Wnioski do pracy magisterskiej

1. **Rola domyślnych zabezpieczeń platformy Android:** Od wersji Android 9 (API 28) system domyślnie blokuje ruch `HTTP`; podatności M5 powstają najczęściej na skutek ręcznego dodania `usesCleartextTraffic="true"` na czas prac deweloperskich i pozostawienia tej flagi w wersji produkcyjnej.
2. **Niewystarczalność samego protokołu HTTPS:** Sam szyfrowany transport TLS chroni przed podsłuchem pasywnym (Wireshark), lecz bez **Certificate Pinningu** nie zabezpiecza przed aktywnym proxy MitM (Burp Suite) w środowiskach z zainstalowanym zaufanym certyfikatem CA użytkownika.
3. **Konieczność podejścia Zero Trust Client:** Możliwość modyfikacji żądań i odpowiedzi w locie (*Intercept*) dowodzi, że interfejs mobilny nie może być traktowany jako zaufane źródło decyzji autoryzacyjnych — każde wywołanie musi być walidowane po stronie serwera.

---

## 8. Ściąga poleceń do szybkiego kopiowania (PowerShell)

```powershell
# 1. Start / przebudowa backendu API (HTTP :8000 i HTTPS :8443)
cd C:\Users\Michal\AndroidOwaspTop10Lab\server
docker compose up -d --build
docker compose ps

# 2. Sprawdzenie dostępności obu portów z hosta
Invoke-RestMethod http://localhost:8000/api/health
$cert = "C:\Users\Michal\AndroidOwaspTop10Lab\server\certs\cert.pem"
curl.exe --cacert $cert -s https://localhost:8443/api/health

# 3. Budowa i instalacja obu wariantów na emulatorze
cd C:\Users\Michal\AndroidOwaspTop10Lab\client
.\gradlew.bat installVulnerableDebug installSecureDebug

# 4. Ręczne sprawdzenie / odświeżenie przekierowania portów ADB
adb reverse tcp:8000 tcp:8000
adb reverse tcp:8443 tcp:8443
adb reverse --list

# 5. Filtry wyświetlania w Wireshark:
# tcp.port == 8000   (ruch jawny HTTP - wariant vulnerable)
# tcp.port == 8443   (ruch szyfrowany TLS - wariant secure)

# 6. Zatrzymanie kontenerów po zakończeniu testów
cd C:\Users\Michal\AndroidOwaspTop10Lab\server
docker compose down
```
