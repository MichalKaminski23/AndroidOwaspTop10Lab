from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, Field
import os

app = FastAPI(
    title="OWASP Mobile Lab API",
    description=("Lokalne środowisko testowe do badań nad bezpieczeństwem aplikacji mobilnych."),
    version="1.0.0",
)

security = HTTPBearer(auto_error=False)

VALID_TOKEN = os.getenv("LAB_API_TOKEN", "jwt_lab_test_token_1234567890")
VALID_USERNAME = os.getenv("LAB_API_USERNAME", "admin")
VALID_PASSWORD = os.getenv("LAB_API_PASSWORD", "admin123")


class LoginRequest(BaseModel):
    username: str = Field(description="Nazwa użytkownika")
    password: str = Field(description="Hasło użytkownika")


@app.post(
    "/api/auth/login",
    summary="Logowanie użytkownika",
    description="Sprawdza dane logowania i zwraca testowy token dostępu.",
    response_description="Wynik logowania z tokenem dostępu",
    tags=["Autoryzacja"],
)
def login(credentials: LoginRequest):
    """
    Punkt końcowy logowania:
    - Wersja podatna aplikacji przesyła dane otwartym tekstem przez HTTP.
    - Wersja zabezpieczona komunikuje się przez HTTPS z przypiętym certyfikatem.
    """
    if credentials.username == VALID_USERNAME and credentials.password == VALID_PASSWORD:
        return {"status": "Sukces", "token": VALID_TOKEN, "wiadomość": "Zalogowano pomyślnie."}
    raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Niepoprawny login lub hasło.")


@app.get(
    "/api/user/account",
    summary="Pobranie danych konta",
    description="Zwraca przykładowe dane konta po poprawnej autoryzacji.",
    response_description="Przykładowe dane konta użytkownika",
    tags=["Dane użytkownika"],
)
def get_account_details(
    auth: HTTPAuthorizationCredentials | None = Depends(security),
):
    """
    Punkt końcowy wrażliwych danych:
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
