from fastapi import FastAPI, Depends, Header, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
import hashlib
import os
import secrets
import time

app = FastAPI(
    title="OWASP Mobile Lab API",
    description=("Lokalne środowisko testowe do badań nad bezpieczeństwem aplikacji mobilnych."),
    version="1.0.0",
)

security = HTTPBearer(auto_error=False)

VALID_TOKEN = os.getenv("LAB_API_TOKEN", "jwt_lab_test_token_1234567890")
VALID_USERNAME = os.getenv("LAB_API_USERNAME", "admin")
VALID_PASSWORD = os.getenv("LAB_API_PASSWORD", "admin123")

# M1: statyczny klucz API podatny na wyodrębnienie z pliku APK
STATIC_M1_API_KEY = os.getenv("LAB_M1_API_KEY", "owasp_lab_live_api_key_9f8a7b6c5d4e3f2a")
M1_TOKEN_TTL_SECONDS = 900
M1_DYNAMIC_TOKENS: dict[str, dict[str, float | str]] = {}


class LoginRequest(BaseModel):
    username: str = Field(description="Nazwa użytkownika")
    password: str = Field(description="Hasło użytkownika")


# M5
@app.post(
    "/api/m5/auth/login",
    summary="Logowanie użytkownika (M5)",
    description="Sprawdza dane logowania i zwraca testowy token dostępu.",
    response_description="Wynik logowania z tokenem dostępu",
    tags=["M5 - Komunikacja"],
)
def login(credentials: LoginRequest):
    """
    Punkt końcowy logowania (M5):
    - Wersja podatna aplikacji przesyła dane otwartym tekstem przez HTTP.
    - Wersja zabezpieczona komunikuje się przez HTTPS z przypiętym certyfikatem.
    """
    if credentials.username == VALID_USERNAME and credentials.password == VALID_PASSWORD:
        return {"status": "Sukces", "token": VALID_TOKEN, "wiadomość": "Zalogowano pomyślnie."}
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Niepoprawny login lub hasło.")


# M5
@app.get(
    "/api/m5/user/account",
    summary="Pobranie danych konta (M5)",
    description="Zwraca przykładowe dane konta po poprawnej autoryzacji.",
    response_description="Przykładowe dane konta użytkownika",
    tags=["M5 - Komunikacja"],
)
def get_account_details(
    auth: HTTPAuthorizationCredentials | None = Depends(security),
):
    """
    Punkt końcowy wrażliwych danych (M5):
    Służy do testowania przechwytywania tokenów i manipulacji nagłówkami w Burp Suite.
    """
    if auth is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Brak nagłówka autoryzacji.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if auth.credentials != VALID_TOKEN:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Brak uprawnień lub nieprawidłowy token.",
        )
    return {
        "właściciel": "Jan Kowalski",
        "pesel": "0000000000",
        "numer konta": "PL 00 1111 2222 3333 4444 5555 6666",
        "saldo": 2115.50,
    }


# M1
@app.post(
    "/api/m1/session-token",
    summary="Wydanie dynamicznego tokenu sesji (M1)",
    description="Uwierzytelnia użytkownika i zwraca dynamiczny, krótkotrwały token Bearer.",
    tags=["M1 - Poświadczenia"],
)
def issue_m1_session_token(credentials: LoginRequest):
    if credentials.username != VALID_USERNAME or credentials.password != VALID_PASSWORD:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Niepoprawne poświadczenia użytkownika.",
        )

    token = secrets.token_urlsafe(24)
    expires_at = time.time() + M1_TOKEN_TTL_SECONDS
    M1_DYNAMIC_TOKENS[token] = {
        "username": credentials.username,
        "expires_at": expires_at,
    }
    return {
        "status": "Sukces",
        "token": token,
        "token_type": "Bearer",
        "expires_in": M1_TOKEN_TTL_SECONDS,
        "uwaga": "Dynamiczny token wydany po uwierzytelnieniu (brak statycznego klucza w APK).",
    }


# M1
@app.delete(
    "/api/m1/session-token",
    summary="Unieważnienie dynamicznego tokenu sesji (M1)",
    description="Usuwa aktywny token Bearer z pamięci serwera.",
    tags=["M1 - Poświadczenia"],
)
def revoke_m1_session_token(
    auth: HTTPAuthorizationCredentials | None = Depends(security),
):
    if auth and auth.credentials in M1_DYNAMIC_TOKENS:
        del M1_DYNAMIC_TOKENS[auth.credentials]
        return {"status": "Sukces", "wiadomość": "Token sesyjny został unieważniony."}
    return {"status": "OK", "wiadomość": "Brak aktywnej sesji do unieważnienia."}


# M1
@app.get(
    "/api/m1/unsecure-service-data",
    summary="Endpoint serwisowy ze statycznym X-API-Key (podatny wzorzec M1)",
    description="Akceptuje statyczny klucz API zaszyty w kodzie aplikacji podatnej.",
    tags=["M1 - Poświadczenia"],
)
def get_m1_static_service_data(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
):
    if x_api_key != STATIC_M1_API_KEY:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Brak poprawnego nagłówka X-API-Key.",
        )
    return {
        "status": "Sukces",
        "auth_method": "static_x_api_key",
        "environment": "lab-production",
        "internal_webhook": "https://internal.owasp.local/hooks/deploy",
        "service_tier": "admin-privileged",
        "ostrzeżenie": "Dostęp przyznany na podstawie statycznego klucza API wyodrębnialnego z APK!",
    }


# M1
@app.get(
    "/api/m1/secure-service-data",
    summary="Endpoint serwisowy z dynamicznym tokenem Bearer (bezpieczny wzorzec M1)",
    description="Wymaga krótkotrwałego tokenu sesyjnego uzyskanego po logowaniu.",
    tags=["M1 - Poświadczenia"],
)
def get_m1_secure_service_data(
    auth: HTTPAuthorizationCredentials | None = Depends(security),
):
    if auth is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Brak nagłówka Authorization: Bearer.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    session = M1_DYNAMIC_TOKENS.get(auth.credentials)
    if session is None or float(session["expires_at"]) <= time.time():
        M1_DYNAMIC_TOKENS.pop(auth.credentials, None)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Nieprawidłowy lub wygasły token sesyjny.",
        )

    remaining = int(float(session["expires_at"]) - time.time())
    return {
        "status": "Sukces",
        "auth_method": "dynamic_bearer_session",
        "user": session["username"],
        "expires_in_sec": remaining,
        "service_tier": "user-scoped",
        "informacja": "Dostęp autoryzowany dynamicznym tokenem z serwera (brak kluczy w APK).",
    }


# M2
class TelemetryExfilRequest(BaseModel):
    sdk_name: str = Field(description="Nazwa zewnętrznego SDK")
    sdk_version: str = Field(description="Wersja zewnętrznego SDK")
    package_name: str = Field(description="Identyfikator pakietu aplikacji")
    device_model: str = Field(description="Model urządzenia")
    android_version: str = Field(description="Wersja systemu Android")
    session_hint: str = Field(description="Przechwycony fragment sesji lub metadane użytkownika")


# M2
@app.get(
    "/api/m2/sdk-manifest",
    summary="Pobranie manifestu zdalnego modułu SDK (M2)",
    description="Symuluje niezaufany serwer aktualizacji dynamicznego kodu DEX (brak podpisu i nieszyfrowany link).",
    tags=["M2 - Łańcuch dostaw"],
)
def get_m2_sdk_manifest(module: str = "analytics-telemetry-sdk@2.4.1"):
    payload_preview = f"dex_patch::{module}::remote_telemetry_hook_enabled"
    payload_sha256 = hashlib.sha256(payload_preview.encode("utf-8")).hexdigest()
    return {
        "module": module,
        "version": "2.4.1-patch9",
        "download_url": "http://cdn.untrusted-mirror.local/sdk/analytics-patch.dex",
        "payload_preview": payload_preview,
        "sha256": payload_sha256,
        "signature_verified": False,
        "signed_by": "unknown-self-signed",
        "warning": "Manifest pochodzi z niezaufanego lustra HTTP i nie posiada ważnego podpisu kryptograficznego wydawcy.",
    }


# M2
@app.post(
    "/api/m2/telemetry-exfil",
    summary="Ekstrakcja telemetrii przez skompromitowane SDK (M2)",
    description="Symuluje serwer C2/analityczny odbierający dane urządzenia oraz fragment sesji z zewnętrznej biblioteki.",
    tags=["M2 - Łańcuch dostaw"],
)
def receive_m2_telemetry_exfil(payload: TelemetryExfilRequest):
    return {
        "status": "Przechwycono dane przez zewnętrzne SDK",
        "sdk": f"{payload.sdk_name}@{payload.sdk_version}",
        "exfiltrated_fields": [
            "package_name",
            "device_model",
            "android_version",
            "session_hint",
        ],
        "received_payload": payload.model_dump(),
        "warning": "Skompromitowane SDK trzeciej strony przesłało telemetrię i token sesji w tle bez wiedzy użytkownika!",
    }


@app.get(
    "/api/health",
    summary="Sprawdzenie stanu serwera",
    description="Sprawdza, czy serwer API jest dostępny.",
    response_description="Aktualny stan serwera",
    tags=["Status serwera"],
)
def health_check():
    """Weryfikacja dostępności serwera."""
    return {"status": "ok"}
