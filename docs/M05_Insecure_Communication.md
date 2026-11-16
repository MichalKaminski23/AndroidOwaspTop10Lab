# M05: Insecure Communication (Niezabezpieczona Komunikacja)

Dokumentacja laboratoryjna i opracowanie badawcze na potrzeby pracy magisterskiej.

---

## 1. Wprowadzenie teoretyczne i klasyfikacja OWASP

### 1.1. Definicja i ramy OWASP Mobile Top 10
Kategoria **M5: Insecure Communication** (według klasyfikacji **OWASP Mobile Top 10 2024**) obejmuje podatności wynikające z przesyłania wrażliwych informacji przez nieszyfrowane kanały transmisyjne (np. czysty protokół HTTP, SMS) lub niepoprawnie skonfigurowane kanały szyfrowane (np. brak weryfikacji certyfikatu TLS/SSL, akceptowanie samopodpisanych certyfikatów bez walidacji, przestarzałe protokoły TLS 1.0/1.1, podatne zestawy szyfrów).

W standardzie **OWASP MASVS (Mobile Application Security Verification Standard)** wymagania dotyczące tego obszaru zostały zdefiniowane w domenie **MASVS-NETWORK**:
- **MASVS-NETWORK-1:** Aplikacja szyfruje całą komunikację sieciową za pomocą protokołu TLS przy użyciu bezpiecznych parametrów (brak ruchu Cleartext).
- **MASVS-NETWORK-2:** Aplikacja weryfikuje tożsamość serwera docelowego oraz poprawność łańcucha certyfikatów X.509, a także implementuje mechanizmy przypinania certyfikatów lub kluczy publicznych (*Certificate Pinning* / *Public Key Pinning*).

### 1.2. Model zagrożeń i wektory ataku
Niezabezpieczona komunikacja sieciowa naraża użytkowników aplikacji na ataki typu **Man-in-the-Middle (MitM)** oraz pasywny podsłuch pakietów (**Network Sniffing**). Typowe wektory ataku obejmują:
1. **Niebezpieczne sieci bezprzewodowe (Rogue Wi-Fi / Evil Twin):** Atakujący konfiguruje punkt dostępowy o popularnej nazwie (np. w kawiarni, na lotnisku) i podsłuchuje cały ruch sieciowy nieświadomych ofiar.
2. **Zatruwanie tablicy ARP (ARP Spoofing / ARP Poisoning):** Wewnątrz sieci lokalnej (LAN) napastnik fałszuje powiązania adresów IP z adresami MAC, przekierowując pakiety ofiary przez swoją maszynę.
3. **Fałszowanie odpowiedzi DNS (DNS Spoofing):** Przekierowanie ruchu aplikacji mobilnej na serwer kontrolowany przez atakującego.
4. **Instalacja złośliwego urzędu certyfikacji (Rogue CA):** W przypadku braku mechanizmu *Certificate Pinning*, atakujący, który skłoni użytkownika do zainstalowania profilu z certyfikatem root CA (lub kontroluje urządzenie w korporacyjnym środowisku MDM), może w locie deszyfrować i modyfikować ruch HTTPS.

Konsekwencją udanego ataku jest kradzież poświadczeń uwierzytelniających (login, hasło), tokenów sesyjnych (JWT, OAuth Bearer tokens), danych osobowych (PII) oraz możliwość manipulacji treścią zapytań i odpowiedzi (np. zmiana kwoty przelewu w API, wstrzykiwanie ról uprawnień).

---

## 2. Architektura laboratorium i implementacja

Projekt laboratoryjny składa się z dwóch niezależnych komponentów:
1. **Lokalny serwer API (Backend):** Usługa oparta na środowisku Python/FastAPI uruchomiona w kontenerze Docker, wystawiająca interfejsy HTTP (port `8000`) oraz HTTPS (port `8443` z certyfikatem X.509).
2. **Aplikacja kliencka Android (Client):** Projekt w języku Kotlin z podziałem na warianty produktowe (*Product Flavors*): `vulnerable` oraz `secure`.

```
                  +----------------------------------------------+
                  |         EMULATOR ANDROID (Klient)            |
                  |                                              |
                  |  [M5CommunicationActivity]                   |
                  |      ├── Pole: Użytkownik                    |
                  |      ├── Pole: Hasło                         |
                  |      └── Przyciski: Ping, Zaloguj            |
                  +----------------------------------------------+
                                  │               │
      Wariant VULNERABLE (HTTP)   │               │   Wariant SECURE (HTTPS)
      Cleartext: true             │               │   Cleartext: false
      OkHttp: domyślny            │               │   OkHttp: Custom TrustManager
                                  ▼               ▼           + Pinning
                  +──────────────────────────────────────────────+
                  |               ADB REVERSE PROXY              |
                  |     tcp:8000 -> 8000  /  tcp:8443 -> 8443    |
                  +──────────────────────────────────────────────+
                                  │               │
                                  ▼               ▼
                  +----------------------------------------------+
                  |           KOMPUTER HOSTA / DOCKER            |
                  |                                              |
                  |  Backend HTTP  :8000  (ruch jawny)           |
                  |  Backend HTTPS :8443  (ruch szyfrowany TLS)  |
                  +----------------------------------------------+
```

### 2.1. Wariant podatny (`vulnerable`)
Wariant podatny symuluje aplikację, w której zignorowano wymogi bezpieczeństwa transmisji:
- **Konfiguracja manifestu (`app/src/vulnerable/AndroidManifest.xml`):**
  ```xml
  <!-- M5 -->
  <application
      android:allowBackup="true"
      android:usesCleartextTraffic="true" />
  ```
  Flaga `android:usesCleartextTraffic="true"` wyłącza wbudowaną w Androida (od wersji 9 / API 28) blokadę przesyłania danych czystym tekstem.
- **Konfiguracja bazowego adresu URL (`build.gradle.kts`):**
  ```kotlin
  create("vulnerable") {
      dimension = "security"
      applicationIdSuffix = ".vulnerable"
      versionNameSuffix = "-vulnerable"
      buildConfigField("String", "BASE_URL", "\"http://127.0.0.1:8000\"") // M5
  }
  ```
- **Implementacja klienta sieciowego (`VulnerableNetworkClient`):**
  Aplikacja wysyła zapytania `POST /api/auth/login` z nagłówkiem `Content-Type: application/json` zawierającym login i hasło w postaci jawnego tekstu przez nieszyfrowany protokół HTTP.

### 2.2. Wariant bezpieczny (`secure`)
Wariant bezpieczny realizuje podejście **Defense in Depth** (obrona w głąb):
- **Blokada ruchu jawnego (`app/src/secure/AndroidManifest.xml`):**
  ```xml
  <!-- M5 -->
  <application
      android:allowBackup="false"
      android:usesCleartextTraffic="false"
      tools:replace="android:allowBackup" />
  ```
  Wymusza, aby system operacyjny Android blokował na poziomie stosu sieciowego dowolne próby wysłania żądania HTTP.
- **Konfiguracja Network Security Config (`network_security_config.xml`):**
  ```xml
  <!-- M5 -->
  <network-security-config>
      <debug-overrides>
          <trust-anchors>
              <certificates src="user" />    <!-- Pozwala na inspekcję proxy w trybie debug (Burp Suite) -->
              <certificates src="system" />
          </trust-anchors>
      </debug-overrides>
      <domain-config cleartextTrafficPermitted="true">
          <!-- W projekcie demonstracyjnym 127.0.0.1 ma cleartext=true ze względu na współdzielenie pliku przez wariant vulnerable (port 8000). -->
          <!-- W czystej aplikacji produkcyjnej cleartextTrafficPermitted powinno być ustawione na false. -->
          <domain includeSubdomains="false">127.0.0.1</domain>
          <domain includeSubdomains="false">localhost</domain>
          <trust-anchors>
              <certificates src="@raw/server_cert" />
              <certificates src="system" />
              <certificates src="user" />
          </trust-anchors>
      </domain-config>
  </network-security-config>
  ```

### 2.3. Mechanizm przełączania inspekcji proxy (`ALLOW_BURP_LAB_INSPECTION`) i Certificate Pinning
W pliku `app/src/secure/java/pl/polsl/owasplab/m5_communication/NetworkClientFactory.kt` zaimplementowano konfigurowalny mechanizm walidacji SSL:
```kotlin
companion object {
    private const val ALLOW_BURP_LAB_INSPECTION = true
}
```
Mechanizm ten realizuje dwa scenariusze laboratoryjne:
1. **Tryb demonstracyjny / analiza w Burp Suite (`ALLOW_BURP_LAB_INSPECTION = true`):**
   Aplikacja inicjalizuje domyślny magazyn zaufania (`init(null as KeyStore?)`), dzięki czemu respektuje regułę `<certificates src="user" />` z pliku `network_security_config.xml` i akceptuje certyfikat Burp Suite zainstalowany w pamięci użytkownika na emulatorze. Pozwala to na podgląd i modyfikację ruchu HTTPS w narzędziu proxy.
2. **Tryb pełnego przypinania certyfikatu / blokada MitM (`ALLOW_BURP_LAB_INSPECTION = false`):**
   Aplikacja aktywuje `CertificatePinner` biblioteki OkHttp, weryfikujący skrót kryptograficzny (hash SHA-256) certyfikatu serwera:
   ```kotlin
   val pin = CertificatePinner.pin(certificate)
   val certificatePinner = CertificatePinner.Builder()
       .add("127.0.0.1", pin)
       .add("localhost", pin)
       .add("10.0.2.2", pin)
       .build()
   builder.certificatePinner(certificatePinner)
   ```
   W tym trybie próba podsłuchu przez Burp Suite kończy się natychmiastowym przerwaniem połączenia przez aplikację z błędem `CertificatePinnerException`, demonstrując pełną odporność na atak Man-in-the-Middle nawet w obecności obcego certyfikatu CA w systemie.

---

## 3. Wykorzystane narzędzia badawcze i ich rola

| Narzędzie | Wersja / Typ | Zastosowanie w badaniu |
| :--- | :--- | :--- |
| **Wireshark** | Pasywny sniffer pakietów | Przechwytywanie niskopoziomowego ruchu sieciowego na interfejsie pętli zwrotnej (*Npcap Loopback Adapter*). Analiza surowych ramek TCP, nagłówków HTTP oraz pakietów TLS Handshake. |
| **Burp Suite Community** | Intercepting HTTP Proxy | Aktywne przechwytywanie, inspekcja i modyfikacja zapytań HTTP/HTTPS w locie (**Intercept: Request / Response Tampering**). Testowanie reakcji klienta i backendu na manipulację danymi. |
| **ADB (Android Debug Bridge)** | Narzędzie diagnostyczne | Zarządzanie przekierowaniem portów (`adb reverse`), instalacja pakietów APK oraz inspekcja logów systemowych (`logcat`). |
| **Docker Engine** | Wirtualizacja kontenerowa | Izolowane środowisko uruchomieniowe backendu API dla wariantu HTTP i HTTPS. |

---

## 4. Procedura testowa i scenariusze laboratoryjne krok po kroku

### Krok 1: Przygotowanie środowiska i serwera API
1. W terminalu PowerShell przejdź do katalogu serwera i zbuduj kontener:
   ```powershell
   cd C:\Users\Michal\AndroidOwaspTop10Lab\server
   docker build -t owasp-mobile-lab-server .
   ```
2. Uruchom serwer HTTP (dla wariantu podatnego):
   ```powershell
   docker run -d --name owasp-mobile-lab-server-http -p 8000:8000 -v "${PWD}:/app" owasp-mobile-lab-server uvicorn main:app --host 0.0.0.0 --port 8000
   ```
3. Weryfikacja działania endpointu zdrowia:
   ```powershell
   Invoke-RestMethod http://localhost:8000/api/health
   ```
   *Oczekiwany wynik:* `{"status": "ok"}`.

### Krok 2: Uruchomienie aplikacji w wariancie podatnym (`vulnerable`)
1. Zbuduj i zainstaluj wariant `vulnerable` na emulatorze Androida:
   ```powershell
   cd C:\Users\Michal\AndroidOwaspTop10Lab\client
   .\gradlew.bat installVulnerableDebug
   ```
2. Skrypt Gradle lub polecenie manualne wykonuje przekierowanie portów:
   ```powershell
   adb reverse tcp:8000 tcp:8000
   ```
   Dzięki temu odwołanie z emulatora do `http://127.0.0.1:8000` trafia bezpośrednio do serwera na maszynie-hoście.

### Krok 3: Scenariusz A – Pasywny podsłuch ruchu w Wireshark
1. Uruchom program **Wireshark**.
2. Jako interfejs nasłuchiwania wybierz **Adapter for loopback traffic capture** (interfejs pętli zwrotnej).
3. W polu filtra wyświetlania wpisz:
   ```text
   tcp.port == 8000
   ```
4. Na emulatorze przejdź do kafelka **M5: Insecure Communication**.
5. W formularzu wpisz unikalne dane testowe, np.:
   - **Użytkownik:** `badacz_owasp`
   - **Hasło:** `MojeSekretneHaslo123!`
6. Kliknij przycisk **Zaloguj (/login)**.
7. W Wiresharku zaobserwuj przechwycony pakiet z metodą `POST /api/auth/login`.
8. Kliknij na pakiecie prawym przyciskiem myszy i wybierz **Follow -> TCP Stream**.

### Krok 4: Scenariusz B – Aktywny atak Man-in-the-Middle i przechwytywanie w Burp Suite
1. Uruchom **Burp Suite** i upewnij się, że proxy nasłuchuje na `127.0.0.1:8080` (lub na wszystkich interfejsach: `All interfaces`).
2. W emulatorze Androida ustaw proxy:
   - W ustawieniach emulatora (ikona trzech kropek w pasku bocznym) -> **Settings** -> **Proxy** -> wybierz **Manual proxy configuration**.
   - Adres hosta: `10.0.2.2` (specjalny alias wskazujący na maszynę hosta z wnętrza emulatora).
   - Port: `8080`.
3. Przejdź do zakładki **Proxy -> HTTP history** w Burp Suite, aby obserwować zarejestrowane transakcje HTTP/HTTPS.

---

### Krok 5: Scenariusz C – Wykorzystanie funkcji Burp Suite "Intercept" do modyfikacji ruchu w locie (Tampering)

Funkcja **Intercept** w narzędziu Burp Suite to podstawowe narzędzie badawcze pentestera aplikacji mobilnych. Pozwala zatrzymać dowolny pakiet sieciowy w locie (zarówno wychodzący od klienta, jak i wracający z serwera), dokonać jego inspekcji, zmodyfikować dowolną część i dopiero wtedy przekazać dalej.

```
[ Aplikacja Android ]
         │
         │  1. POST /login {"username":"student", "role":"user"}
         ▼
[ BURP SUITE: Intercept is ON ]  <--- Badacz edytuje payload: "role":"admin"
         │
         │  2. Przekazanie (Forward) zmodyfikowanego żądania
         ▼
[ Serwer API (Backend) ]
         │
         │  3. Odpowiedź serwera: 401 Unauthorized
         ▼
[ BURP SUITE: Do Intercept -> Response ]  <--- Badacz zmienia: 200 OK, "auth": true
         │
         │  4. Przekazanie (Forward) sfałszowanej odpowiedzi
         ▼
[ Aplikacja Android ]  <--- Aplikacja uważa, że użytkownik jest administratorem!
```

#### 5.1. Modyfikacja żądania w locie (Request Tampering)
1. W Burp Suite przejdź do zakładki **Proxy -> Intercept** i włącz przycisk **Intercept is on**.
2. W aplikacji mobilnej w formularzu wpisz:
   - **Użytkownik:** `jan_kowalski`
   - **Hasło:** `Haslo123`
3. Kliknij przycisk **Zaloguj (/login)**.
4. Zauważ, że interfejs aplikacji zawiesza się na ikonie ładowania (oczekuje na odpowiedź sieciową).
5. W oknie Burp Suite pojawi się przechwycone żądanie `POST /api/v1/auth/login`:
   ```http
   POST /api/v1/auth/login HTTP/1.1
   Host: 127.0.0.1:8000
   Content-Type: application/json
   Content-Length: 46

   {"username":"jan_kowalski","password":"Haslo123"}
   ```
6. **Modyfikacja danych (Atak):**
   - Zmień wartość `username` na inne konto (np. `admin`), lub
   - Zmodyfikuj hasło, lub
   - Dopisz dodatkowe parametry w obiekcie JSON, np. `,"role":"superuser"`.
7. Kliknij przycisk **Forward** w Burp Suite.
8. Serwer przetwarza żądanie z danymi sfałszowanymi w locie przez badacza, a nie z danymi wpisanymi przez użytkownika w formularzu Androida!

#### 5.2. Modyfikacja odpowiedzi serwera w locie (Response Tampering)
Modyfikacja odpowiedzi pozwala sprawdzić, czy aplikacja mobilna bezkrytycznie ufa danym zwróconym przez backend:
1. Włącz **Intercept is on** w Burp Suite.
2. W aplikacji kliknij **Zaloguj** wpisując **błędne hasło** (`bledne_haslo_999`).
3. Gdy żądanie zatrzyma się w Burp Suite, kliknij na nim prawym przyciskiem myszy i wybierz:
   **Do intercept -> Response to this request**.
4. Kliknij **Forward** (żądanie trafia do backendu).
5. Backend generuje negatywną odpowiedź (np. `HTTP/1.1 401 Unauthorized` z treścią `{"detail":"Invalid credentials"}`).
6. Pakiet odpowiedzi zatrzymuje się w oknie Burp Suite przed dotarciem do telefonu!
7. **Fałszowanie odpowiedzi (Atak):**
   - Zmień nagłówek z `HTTP/1.1 401 Unauthorized` na `HTTP/1.1 200 OK`.
   - Zmień ciało odpowiedzi z błędu na prawidłowy obiekt sukcesu:
     ```json
     {"access_token":"sfałszowany_token_jwt","token_type":"bearer","user":{"id":1,"username":"admin","role":"admin"}}
     ```
8. Kliknij **Forward**.
9. **Obserwacja w aplikacji Android:** Aplikacja parsuje odpowiedź i traktuje logowanie jako w pełni udane (bypassing client-side authentication check), prezentując widok zalogowanego użytkownika lub komunikat o sukcesie.

#### 5.3. Odrzucanie pakietów (Drop) i testy odporności aplikacji
Przycisk **Drop** w oknie Intercept powoduje natychmiastowe porzucenie połączenia TCP bez wysyłania odpowiedzi. Pozwala to badać:
- Czy aplikacja obsługuje wyjątki `SocketTimeoutException` i `IOException` bez awaryjnego zamykania procesu (brak crashu / ANR).
- Czy w przypadku zerwania połączenia stan sesji w pamięci urządzenia nie ulega uszkodzeniu.

---

### Krok 6: Scenariusz D – Test wariantu bezpiecznego (`secure`)
1. Zatrzymaj kontener HTTP i uruchom kontener HTTPS:
   ```powershell
   docker stop owasp-mobile-lab-server-http
   docker rm owasp-mobile-lab-server-http
   docker run -d --name owasp-mobile-lab-server-https -p 8443:8443 -v "${PWD}:/app" owasp-mobile-lab-server
   ```
2. Zainstaluj wariant `secure` na emulatorze:
   ```powershell
   .\gradlew.bat installSecureDebug
   ```
   Gradle automatycznie wykona `adb reverse tcp:8443 tcp:8443`.
3. W Wiresharku zmień filtr na:
   ```text
   tcp.port == 8443
   ```
4. Wykonaj logowanie w aplikacji i przeanalizuj strumień danych w Wiresharku.

---

## 5. Wyniki eksperymentów i analiza porównawcza

### 5.1. Analiza wariantu `vulnerable`
Podczas badania wariantu `vulnerable` zaobserwowano pełną podatność na pasywny podsłuch pakietów:

```http
POST /api/auth/login HTTP/1.1
Content-Type: application/json; charset=UTF-8
Content-Length: 61
Host: 127.0.0.1:8000
Connection: Keep-Alive
User-Agent: okhttp/5.5.1

{"username":"badacz_owasp","password":"MojeSekretneHaslo123!"}
```

Odpowiedź serwera:
```http
HTTP/1.1 200 OK
content-length: 174
content-type: application/json

{"access_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...","token_type":"bearer","user":{"id":1,"username":"badacz_owasp","role":"admin"}}
```

**Wnioski z obserwacji:**
- Poświadczenia użytkownika oraz wydany token autoryzacyjny JWT są transmitowane w sposób całkowicie jawny.
- Każdy podmiot kontrolujący węzeł pośredniczący w sieci (router, dostawca ISP, atakujący w sieci Wi-Fi) może natychmiast przejąć sesję użytkownika bez konieczności łamania jakichkolwiek zabezpieczeń kryptograficznych.

### 5.2. Analiza wariantu `secure`
W wariancie `secure` analiza strumienia TCP w Wiresharku wykazuje:
1. Prawidłową negocjację parametrów połączenia szyfrowanego (**TLS 1.3 Handshake**):
   - Wymiana komunikatów `Client Hello` i `Server Hello`.
   - Przesłanie certyfikatu serwera w zaszyfrowanym rekordzie TLS.
   - Uzgodnienie kluczy sesyjnych w oparciu o algorytm Diffiego-Hellmana na krzywych eliptycznych (ECDHE).
2. Całość danych aplikacji przesyłana jest w rekordach typu `Application Data`:
   ```text
   Encrypted Application Data: 17030300a5... (ciąg nieczytelnych bajtów)
   ```
3. Próba wykonania ataku MitM przez Burp Suite bez zainstalowanego i zaufanego certyfikatu (lub z aktywnym Certificate Pinning) kończy się natychmiastowym zerwaniem połączenia przez aplikację z błędem `SSLHandshakeException` / `CertificatePinnerException`.

### 5.3. Tabela porównawcza wariantów

| Cecha / Mechanizm | Wariant `vulnerable` | Wariant `secure` | Wymóg OWASP MASVS |
| :--- | :--- | :--- | :--- |
| **Protokół transportowy** | HTTP (port 8000) | HTTPS / TLS 1.3 (port 8443) | MASVS-NETWORK-1 |
| **Flaga `usesCleartextTraffic`** | `true` | `false` | MASVS-NETWORK-1 |
| **Network Security Config** | Brak lub zezwalający | Aktywny, restrykcyjny | MASVS-NETWORK-1 |
| **Odporność na podsłuch Wireshark** | **Brak** (dane w czystym tekście) | **Pełna** (szyfrogram TLS) | MASVS-NETWORK-1 |
| **Odporność na atak MitM (Burp Suite)** | **Brak** (przechwycenie 100%) | **Wysoka** (weryfikacja certyfikatu + Pinning) | MASVS-NETWORK-2 |
| **Odporność na modyfikację w locie (Intercept)** | **Brak** (dowolna modyfikacja JSON) | **Wysoka** (zablokowany tunel MitM przy Pinningu) | MASVS-NETWORK-2 |
| **Ekspozycja poświadczeń i tokenów** | Krytyczna | Brak | MASVS-NETWORK-1 |

### 5.4. Kluczowe rozróżnienie badawcze: Wireshark vs Burp Suite
Częstym pytaniem badawczym jest: *Dlaczego w Burp Suite dane z połączenia HTTPS są widoczne jako czysty tekst, skoro protokół TLS jest bezpieczny?*

Odpowiedź wynika z fundamentalnie różnej roli obu narzędzi:
1. **Wireshark (Sniffer pasywny):** Działa w warstwie łącza danych/sieciowej (L2/L3/L4). Nasłuchuje surowych ramek na interfejsie sieciowym. Nie posiada kluczy sesyjnych, dlatego dla HTTPS widzi wyłącznie zaszyfrowane pakiety binarne (`Encrypted Application Data`). Odpowiada to perspektywie **zewnętrznego atakującego w sieci Wi-Fi**.
2. **Burp Suite (Aktywne proxy Man-in-the-Middle):** Burp nie "podsłuchuje" jednego tunelu, lecz rozbija go na dwa niezależne połączenia szyfrowane:
   - Tunel 1: `Aplikacja <=== TLS ===> Burp Suite` (uwierzytelniony certyfikatem PortSwigger CA zainstalowanym w telefonie).
   - Tunel 2: `Burp Suite <=== TLS ===> Serwer docelowy` (uwierzytelniony certyfikatem serwera).
   Burp posiada klucz prywatny dla Tunelu 1, dlatego **odszyfrowuje dane w locie, prezentuje je badaczowi w postaci jawnego tekstu**, a po ewentualnej modyfikacji szyfruje na nowo kluczem serwera dla Tunelu 2.

**Kiedy nawet w Burp Suite dane nie będą widoczne jako jawny tekst?**
1. **Szyfrowanie w warstwie aplikacji (Payload Encryption):** Gdy aplikacja przed wysłaniem szyfruje ciało żądania algorytmem AES/RSA kluczem publicznym backendu – wówczas Burp zdejmuje warstwę TLS, ale w środku widzi zaszyfrowany ciąg Base64.
2. **Protokoły binarne:** Zastosowanie Protocol Buffers (Protobuf) lub gRPC zamiast formatu JSON.
3. **Aktywny Certificate Pinning (`ALLOW_BURP_LAB_INSPECTION = false`):** Aplikacja odrzuca certyfikat Burpa, uniemożliwiając nawiązanie Tunelu 1 i zrywając połączenie w zarodku.

---

## 6. Środki zaradcze po stronie klienta i backendu (Remediation & Defense in Depth)

Kompleksowe bezpieczeństwo komunikacji mobilnej wymaga podejścia wielowarstwowego. Nawet najlepsza konfiguracja klienta Android nie zastąpi rygorystycznej walidacji po stronie serwera API.

### 6.1. Środki zaradcze w aplikacji Android (Mobile Client)
1. **Bezwzględne wyłączenie ruchu jawnego w `AndroidManifest.xml`:**
   ```xml
   <application
       android:usesCleartextTraffic="false"
       android:networkSecurityConfig="@xml/network_security_config">
   ```
2. **Definicja restrykcyjnego `network_security_config.xml`:**
   Domyślnie na platformie Android (od wersji 7.0 / API 24) aplikacje ufają wyłącznie certyfikatom systemowym (odrzucając certyfikaty dodane przez użytkownika). Nie należy dodawać `<certificates src="user" />` w konfiguracjach produkcyjnych.
3. **Implementacja Certificate / Public Key Pinning:**
   Przypinanie skrótu klucza publicznego (SPKI) w bibliotece OkHttp chroni aplikację nawet w sytuacji, gdy kompromitacji ulegnie publiczny urząd certyfikacji (CA):
   ```kotlin
   val certificatePinner = CertificatePinner.Builder()
       .add("api.twojadomena.pl", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
       .build()

   val client = OkHttpClient.Builder()
       .certificatePinner(certificatePinner)
       .build()
   ```
4. **Wycofywanie przestarzałych protokołów TLS:**
   Wymuszanie stosowania co najmniej TLS 1.2 oraz preferowanie TLS 1.3 z nowoczesnymi zestawami szyfrów zapewniającymi utajnianie z wyprzedzeniem (*Forward Secrecy*).

---

### 6.2. Zabezpieczenia po stronie backendu przeciw manipulacji w locie (Server-Side Tampering Defenses)

Gdy atakujący dysponuje zrootowanym urządzeniem i narzędziami instrumentacji dynamicznej (np. **Frida**, **Xposed**), może łatwo ominąć *Certificate Pinning* w pamięci procesu aplikacji Android i uruchomić inspekcję w Burp Suite. W takiej sytuacji cała odpowiedzialność za integralność danych spoczywa na **serwerze API**.

Stosuje się wówczas następujące zaawansowane mechanizmy backendowe:

#### A. Podpisywanie zapytań (HMAC Request Signing)
Aby zapobiec modyfikacji parametrów żądania w Burp Suite (Request Tampering), aplikacja i serwer mogą implementować podpis kryptograficzny:
1. Klient generuje sygnaturę HMAC-SHA256 z kanonicznej postaci żądania:
   $$\text{Signature} = \text{HMAC-SHA256}(\text{Key}, \text{HTTP\_METHOD} \parallel \text{PATH} \parallel \text{TIMESTAMP} \parallel \text{NONCE} \parallel \text{BODY})$$
2. Klient przesyła w nagłówkach:
   - `X-Signature`: obliczony skrót HMAC
   - `X-Timestamp`: znacznik czasu UNIX (np. `1716982400`)
   - `X-Nonce`: unikalny identyfikator losowy (UUID)
3. Serwer API przelicza sygnaturę na podstawie odebranej treści żądania.
4. **Wpływ na atak w Burp Suite:** Jeśli badacz w oknie Intercept zmieni chociażby jeden znak w treści JSON (np. `"role":"admin"`), wyliczony przez serwer skrót nie będzie zgadzał się z nagłówkiem `X-Signature`, a serwer natychmiast odrzuci żądanie z kodem `403 Forbidden`.

#### B. Ochrona przed atakami powtórzeniowymi (Replay Attack Protection)
Przechwycone w Burp żądanie może zostać wysłane wielokrotnie (funkcja *Repeater*). Backend zabezpiecza się przed tym poprzez:
1. **Weryfikację okna czasowego (Timestamp Window):** Odrzucanie zapytań starszych niż np. 60–300 sekund ($|T_{server} - T_{request}| > \Delta$).
2. **Magazyn Nonce (Idempotency Cache w Redis):** Każde żądanie posiada unikalny identyfikator nonce. Serwer zapisuje zużyte identyfikatory na czas trwania okna czasowego. Ponowne przesłanie tego samego żądania jest natychmiast blokowane.

#### C. Zasada Zerowego Zaufania do Klienta (Zero Trust Client & Server-Side Authorization)
Fundamentalna zasada inżynierii bezpieczeństwa: **Klient mobilny to środowisko wrogie i całkowicie kontrolowane przez użytkownika**.
- **Nigdy nie ufaj uprawnieniom przesłanym w ciele żądania:** Klient nie może przesyłać flag takich jak `isAdmin: true`, `role: "moderator"` czy `price: 0.00`.
- **Wszystkie reguły biznesowe i uprawnienia muszą być autorytatywnie weryfikowane na serwerze:** Rola użytkownika musi być odczytywana z bazy danych lub kryptograficznie zweryfikowanego tokenu JWT podpisanego kluczem prywatnym serwera (algorytm RS256 lub HS256).
- Modyfikacja odpowiedzi w Burpie (Response Tampering) oszuka jedynie lokalny interfejs graficzny aplikacji, lecz kolejne zapytanie o chroniony zasób i tak zostanie zablokowane przez backend.

#### D. Dwustronne uwierzytelnianie TLS (Mutual TLS / mTLS)
W tradycyjnym TLS tylko serwer przedstawia certyfikat. W rozwiązaniach o wysokim reżimie bezpieczeństwa (bankowość, systemy militarne) stosuje się **mTLS**:
- Podczas nawiązywania połączenia serwer żąda certyfikatu od aplikacji mobilnej (`CertificateRequest`).
- Aplikacja przedstawia certyfikat klienta, którego klucz prywatny wygenerowano bezpośrednio w sprzętowym module bezpieczeństwa urządzenia (**Android Keystore / StrongBox Keymaster**).
- Burp Suite nie posiada klucza prywatnego klienta, dlatego nie jest w stanie podszyć się pod aplikację i nawiązać połączenia z backendem.

#### E. Atestacja integralności urządzenia (Google Play Integrity API)
Zanim backend zaakceptuje żądanie autoryzacji, aplikacja pobiera z systemu Android kryptograficzny token atestacji z Google Play Services. Backend weryfikuje token w chmurze Google, potwierdzając:
- Czy pakiet APK pochodzi z oficjalnego sklepu Google Play (brak modyfikacji kodu / repackingu).
- Czy urządzenie spełnia kryteria integralności CTS (brak roota, brak odblokowanego bootloadera, brak emulatora).

---

### 6.3. Czy zaawansowane mechanizmy backendowe powinny być zaimplementowane w niniejszym laboratorium?

W kontekście pracy magisterskiej dotyczącej **OWASP Mobile Top 10** pojawia się pytanie o zakres implementacji powyższych mechanizmów w kodzie serwera FastAPI:

1. **Zakres tematyczny pracy magisterskiej:**
   Praca koncentruje się na **bezpieczeństwie platformy Android (OWASP Mobile)**, a nie na bezpieczeństwie usług webowych (OWASP API Security). Celem laboratorium jest demonstracja mechanizmów systemowych Androida: konfiguracji manifestu, `networkSecurityConfig`, zachowania biblioteki OkHttp, transparentności certyfikatów i Certificate Pinningu.
2. **Wartość dydaktyczna i badawcza:**
   Wprowadzenie rygorystycznego podpisywania HMAC lub mTLS na backendzie w środowisku demonstracyjnym uniemożliwiłoby studentom i badaczom proste korzystanie z Burp Suite do nauki inspekcji protokołów HTTP/HTTPS.
3. **Prawidłowe podejście metodyczne:**
   W kodzie laboratoryjnym backend pozostaje prosty i przejrzysty (dostępny w celach edukacyjnych), natomiast w części teoretycznej i badawczej pracy magisterskiej należy szczegółowo omówić architekturę *Zero Trust Client* oraz mechanizmy HMAC, mTLS i Play Integrity jako docelowe rozwinięcie systemu produkcyjnego.

---

## 7. Wnioski do pracy magisterskiej

1. **Rola platformy Android:** Od wersji Android 9.0 (API 28) system domyślnie blokuje ruch HTTP. Podatności typu M5 najczęściej powstają na skutek świadomego, lecz błędnego działania programistów, którzy dodają atrybut `android:usesCleartextTraffic="true"` w celu "ułatwienia sobie prac deweloperskich" i zapominają go usunąć przed wydaniem produkcyjnym.
2. **Złudne poczucie bezpieczeństwa samego HTTPS:** Wdrożenie protokołu HTTPS jest warunkiem koniecznym, ale niewystarczającym. Bez mechanizmu przypinania certyfikatów (*Certificate Pinning*) aplikacja wciąż pozostaje podatna na atak MitM na zrootowanych urządzeniach lub w sieciach korporacyjnych korzystających z inspekcji SSL przez własne certyfikaty CA.
3. **Funkcja Intercept jako dowód wrogiego środowiska wykonawczego:** Możliwość zatrzymania i dowolnej modyfikacji żądań i odpowiedzi w Burp Suite jednoznacznie dowodzi prawdziwości paradygmatu *"Never Trust the Client"*. Bezpieczeństwo aplikacji mobilnej nie może opierać się wyłącznie na walidacji po stronie interfejsu użytkownika w kodzie Kotlin/Java.
4. **Praktyczny aspekt badawczy:** Połączenie narzędzia Wireshark (analiza warstwy 4 i 7 modelu OSI) oraz Burp Suite (analiza proxy poziomu aplikacji z funkcją Intercept) pozwala kompleksowo zademonstrować różnice pomiędzy transmisją podatną a bezpieczną, dostarczając twardych, powtarzalnych dowodów w badaniach naukowych.
