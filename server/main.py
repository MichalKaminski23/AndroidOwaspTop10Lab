"""Punkt wejściowy serwera FastAPI dla laboratorium Android OWASP Top 10."""

from fastapi import FastAPI

from routers import m1_credentials, m2_supplychain, m3_auth, m4_validation, m5_communication

app = FastAPI(
    title="OWASP Mobile Lab API",
    description="Lokalne środowisko testowe do badań nad bezpieczeństwem aplikacji mobilnych.",
    version="1.0.0",
)

app.include_router(m1_credentials.router)
app.include_router(m2_supplychain.router)
app.include_router(m3_auth.router)
app.include_router(m4_validation.router)
app.include_router(m5_communication.router)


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
