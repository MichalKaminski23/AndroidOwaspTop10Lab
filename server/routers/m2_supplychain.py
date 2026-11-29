"""M2: Inadequate Supply Chain Security (Niewystarczające Bezpieczeństwo Łańcucha Dostaw)."""

import hashlib
from fastapi import APIRouter
from pydantic import BaseModel, Field

router = APIRouter(prefix="/api/m2", tags=["M2 - Łańcuch dostaw"])


class TelemetryExfilRequest(BaseModel):
    sdk_name: str = Field(description="Nazwa zewnętrznego SDK")
    sdk_version: str = Field(description="Wersja zewnętrznego SDK")
    package_name: str = Field(description="Identyfikator pakietu aplikacji")
    device_model: str = Field(description="Model urządzenia")
    android_version: str = Field(description="Wersja systemu Android")
    session_hint: str = Field(description="Przechwycony fragment sesji lub metadane użytkownika")


@router.get(
    "/sdk-manifest",
    summary="Pobranie manifestu zdalnego modułu SDK (M2)",
    description="Symuluje niezaufany serwer aktualizacji dynamicznego kodu DEX (brak podpisu i nieszyfrowany link).",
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


@router.post(
    "/telemetry-exfil",
    summary="Ekstrakcja telemetrii przez skompromitowane SDK (M2)",
    description="Symuluje serwer C2/analityczny odbierający dane urządzenia oraz fragment sesji z zewnętrznej biblioteki.",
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
