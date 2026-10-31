# M05 – Niezabezpieczona komunikacja

## Wstęp

M05 pokazuje problem niezabezpieczonej komunikacji aplikacji mobilnej z
serwerem. Wariant podatny przesyła dane przez zwykły protokół HTTP, więc
ruch może zostać podejrzany lub zmieniony. Wariant bezpieczny korzysta z
HTTPS i certyfikatu serwera.

Laboratorium używa lokalnego serwera API oraz aplikacji Android. Dane
logowania i dane konta są przykładowe i służą wyłącznie do testów.

## Cel ćwiczenia

Celem jest porównanie dwóch sposobów komunikacji:

- `vulnerable` — aplikacja używa HTTP, więc dane nie są szyfrowane podczas
  przesyłania;
- `secure` — aplikacja używa HTTPS oraz weryfikacji certyfikatu serwera.

Podczas testu należy zwrócić uwagę na adres żądania, zastosowany protokół
oraz możliwość odczytania danych logowania i tokenu. W wariancie podatnym
żądania są przesyłane do `http://127.0.0.1:8000`, a w bezpiecznym do
`https://127.0.0.1:8443`.

## Co jest potrzebne

- Windows z zainstalowanym Android Studio;
- Android SDK, platform-tools (`adb`) i emulator Androida;
- JDK zgodne z konfiguracją Android Studio;
- Docker Desktop z uruchomionym Docker Engine;
- sklonowane repozytorium projektu.

Nie należy używać tego laboratorium ani przykładowych danych w środowisku
produkcyjnym.

## Uruchomienie krok po kroku

### 1. Uruchom emulator

1. Otwórz projekt `client` w Android Studio.
2. W Android Studio otwórz **Device Manager**.
3. Uruchom dowolny emulator Androida.
4. Sprawdź, czy urządzenie jest widoczne:

   ```powershell
   adb devices
   ```

   Na liście powinno pojawić się urządzenie ze statusem `device`.

### 2. Uruchom serwer API

W drugim oknie PowerShell przejdź do katalogu serwera i zbuduj obraz:

```powershell
cd C:\Users\Michal\AndroidOwaspTop10Lab\server
docker build -t owasp-mobile-lab-server .
```

Uruchom serwer HTTP dla wariantu podatnego:

```powershell
docker run -d --name owasp-mobile-lab-server-http -p 8000:8000 `
  -v "${PWD}:/app" owasp-mobile-lab-server `
  uvicorn main:app --host 0.0.0.0 --port 8000
```

Sprawdź, czy serwer działa:

```powershell
Invoke-RestMethod http://localhost:8000/api/health
```

Oczekiwana odpowiedź:

```text
status
------
ok
```

Do uruchomienia wariantu bezpiecznego zatrzymaj kontener HTTP i uruchom
serwer HTTPS:

```powershell
docker stop owasp-mobile-lab-server-http
docker rm owasp-mobile-lab-server-http
docker run -d --name owasp-mobile-lab-server-https -p 8443:8443 `
  -v "${PWD}:/app" owasp-mobile-lab-server
```

Sprawdzenie serwera HTTPS:

```powershell
curl.exe -k https://localhost:8443/api/health
```

### 3. Zbuduj i uruchom aplikację

W kolejnym oknie PowerShell przejdź do katalogu klienta:

```powershell
cd C:\Users\Michal\AndroidOwaspTop10Lab\client
```

Wariant podatny (HTTP):

```powershell
.\gradlew.bat installVulnerableDebug
```

Wariant bezpieczny (HTTPS):

```powershell
.\gradlew.bat installSecureDebug
```

Każde z powyższych poleceń instaluje odpowiedni wariant na uruchomionym
emulatorze. Można też otworzyć aplikację z Android Studio, wybierając
odpowiedni wariant w panelu **Build Variants**.

### 4. Wykonaj test

1. Otwórz zainstalowaną aplikację.
2. W ustawieniach sieci, zębatka prawy górny róg, należy dodać proxy w ustawieniach zaawansowanych. W tym celu należy wprowadzić adres i port proxy, 10.0.2.2 oraz port 8080. Dzięki temu ruch sieciowy będzie przechwytywany przez narzędzie proxy, np. Burp Suite.
3. Ze strony burp należy pobrać certyfikat i zainstalować go w systemie Android. W tym celu należy w ustawieniach Androida przejść do sekcji Bezpieczeństwo i lokalizacja -> Zaawansowane -> Szyfrowanie i dane uwierzytelniające -> Zainstaluj z pamięci urządzenia. Należy wybrać pobrany certyfikat i nadać mu nazwę, np. Burp Suite.
4. Dane testowe:
   - użytkownik: `admin`
   - hasło: `admin123`
     Są zapisane w kodzie aplikacji i służą wyłącznie do testów.
5. Wykonaj logowanie.
6. Sprawdź żądanie logowania i pobranie danych konta.
7. Porównaj zachowanie wariantu `vulnerable` i `secure`, np. podczas
   obserwacji ruchu w narzędziu proxy- w tym celu należy uruchomić Burp Suite i ustawić w nim proxy na porcie 8080. W wariancie podatnym ruch jest przesyłany przez HTTP, więc można odczytać dane logowania i token. W wariancie bezpiecznym ruch jest szyfrowany przez HTTPS, więc nie można odczytać zawartości żądań.
8. W celu przejrzenia pakietów danych w wariancie bezpiecznym można użyć narzędzia Wireshark, które pozwala na przechwycenie ruchu sieciowego. W tym celu należy z ustawień proxy emulatora zmienić z manual na auto i uruchomić Wireshark i wybrać interfejs sieciowy (Adapter for loopback traffic capture), przez który przechodzi ruch z emulatora. W wariancie podatnym można zobaczyć zawartość żądań HTTP (należy wpisać w filtrze tcp.port == 8000), natomiast w wariancie bezpiecznym ruch HTTPS (tcp.port == 8443) jest szyfrowany i nie można odczytać zawartości żądań.

Adresy używane przez aplikację są ustawione w konfiguracji Gradle:

- `vulnerable`: `http://127.0.0.1:8000`;
- `secure`: `https://127.0.0.1:8443`.

Gradle wykonuje także `adb reverse`, dzięki czemu `127.0.0.1` w emulatorze
wskazuje na komputer hosta.

## Dostępne endpointy

Serwer udostępnia trzy endpointy:

- `GET /api/health` — sprawdza, czy serwer działa;
- `POST /api/auth/login` — przyjmuje login i hasło oraz zwraca token;
- `GET /api/user/account` — zwraca przykładowe dane konta po autoryzacji.

Dokumentacja API jest dostępna w przeglądarce pod adresem `/docs`, np.
`http://localhost:8000/docs` lub `https://localhost:8443/docs`.

## Oczekiwany rezultat

Po poprawnym wykonaniu ćwiczenia:

1. wariant `vulnerable` loguje się przez HTTP;
2. wariant `secure` loguje się przez HTTPS;
3. oba warianty mogą pobrać dane testowego konta;
4. obserwacja ruchu pokazuje, że HTTPS chroni zawartość żądań przed prostym
   odczytem.

Jeżeli wariant bezpieczny odrzuca połączenie z powodu certyfikatu, jest to
związane z laboratoryjnym, lokalnym certyfikatem serwera. Nie należy wyłączać
weryfikacji certyfikatu w kodzie aplikacji jako rozwiązania produkcyjnego.

## Najczęstsze problemy

- **`adb devices` nie pokazuje emulatora** — uruchom emulator i sprawdź, czy
  w Android Studio działa poprawny moduł SDK/platform-tools.
- **Port `8000` lub `8443` jest zajęty** — zatrzymaj poprzedni kontener albo
  sprawdź go poleceniem `docker ps`.
- **Aplikacja nie łączy się z serwerem** — sprawdź `/api/health` oraz wykonaj
  `adb reverse --list`.
- **Błąd certyfikatu HTTPS** — upewnij się, że uruchomiono kontener HTTPS i
  zbudowano wariant `secure`, a nie `vulnerable`.

Szczegóły konfiguracji serwera, certyfikatów i alternatywnego uruchomienia bez
Dockera znajdują się w [README serwera](../server/README.md).

## Zatrzymanie środowiska

Po zakończeniu pracy zatrzymaj i usuń używany kontener:

```powershell
docker stop owasp-mobile-lab-server-http
docker rm owasp-mobile-lab-server-http
```

W przypadku wariantu HTTPS użyj odpowiednio nazwy
`owasp-mobile-lab-server-https`.
