"""M5: Insecure Communication (Niezabezpieczona Komunikacja)."""

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials

from core.config import LoginRequest, VALID_PASSWORD, VALID_TOKEN, VALID_USERNAME, security

router = APIRouter(prefix="/api/m5", tags=["M5 - Komunikacja"])


@router.post(
    "/auth/login",
    summary="Logowanie użytkownika (M5)",
    description="Sprawdza dane logowania i zwraca testowy token dostępu.",
    response_description="Wynik logowania z tokenem dostępu",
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


@router.get(
    "/user/account",
    summary="Pobranie danych konta (M5)",
    description="Zwraca przykładowe dane konta po poprawnej autoryzacji.",
    response_description="Przykładowe dane konta użytkownika",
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
