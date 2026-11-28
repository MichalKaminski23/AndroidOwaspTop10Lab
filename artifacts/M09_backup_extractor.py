"""Narzędzie M09 do tworzenia i ekstrakcji kopii zapasowych Androida (.ab)."""

import argparse
import io
import os
import shutil
import subprocess
import sys
import tarfile
import zlib
from pathlib import Path

PACKAGES = {
    "vulnerable": "pl.polsl.owasplab.vulnerable",
    "secure": "pl.polsl.owasplab.secure",
}

SCRIPT_DIR = Path(__file__).resolve().parent
BACKUPS_DIR = SCRIPT_DIR / "M09_backups"


def resolve_adb() -> str:
    """Znajduje plik wykonywalny adb w PATH lub Android SDK."""
    adb_in_path = shutil.which("adb")
    if adb_in_path:
        return adb_in_path

    candidates: list[Path] = []
    for env_var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        sdk_root = os.environ.get(env_var)
        if sdk_root:
            candidates.append(Path(sdk_root) / "platform-tools" / "adb.exe")
            candidates.append(Path(sdk_root) / "platform-tools" / "adb")

    local_appdata = os.environ.get("LOCALAPPDATA")
    if local_appdata:
        candidates.append(Path(local_appdata) / "Android" / "Sdk" / "platform-tools" / "adb.exe")

    home = Path.home()
    candidates.extend([
        home / "Android" / "Sdk" / "platform-tools" / "adb",
        home / "Library" / "Android" / "sdk" / "platform-tools" / "adb",
    ])

    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)

    raise FileNotFoundError(
        "Nie znaleziono narzędzia 'adb'. Dodaj platform-tools do PATH lub ustaw ANDROID_HOME."
    )


def ensure_connected_device(adb: str) -> None:
    """Sprawdza, czy podłączone jest co najmniej jedno aktywne urządzenie/emulator."""
    result = subprocess.run([adb, "devices"], capture_output=True, text=True, check=True)
    active = [
        line for line in result.stdout.splitlines()[1:]
        if line.strip() and line.strip().endswith("\tdevice")
    ]
    if not active:
        raise RuntimeError(
            "Brak aktywnego emulatora/urządzenia w 'adb devices'. Uruchom emulator i spróbuj ponownie."
        )


def run_adb_backup(adb: str, package_name: str, ab_path: Path) -> None:
    """Tworzy kopię zapasową przez 'adb backup' dla podanego pakietu."""
    ab_path.parent.mkdir(parents=True, exist_ok=True)
    print(f"\n[*] Tworzenie kopii zapasowej pakietu: {package_name}")
    print(f"    Plik docelowy: {ab_path}")
    print('    [!] Zatwierdź na ekranie emulatora/telefonu: "Utwórz kopię zapasową moich danych" (bez hasła)...')

    subprocess.run(
        [adb, "backup", "-f", str(ab_path), "-noapk", package_name],
        check=True,
    )

    if not ab_path.exists():
        raise RuntimeError(f"Plik kopii '{ab_path}' nie został utworzony.")
    print(f"[+] Zapisano plik .ab ({ab_path.stat().st_size} bajtów).")


def preview_extracted_files(output_dir: Path, members: list[tarfile.TarInfo]) -> None:
    """Wyświetla krótki podgląd zawartości wyekstrahowanych plików tekstowych i binarnych."""
    for member in members:
        if not member.isfile():
            continue
        file_path = output_dir / member.name
        if not file_path.is_file():
            continue

        name_lower = file_path.name.lower()
        if name_lower.endswith((".xml", ".txt")):
            content = file_path.read_text(encoding="utf-8", errors="replace").strip()
            print(f"\n    --- Podgląd {member.name} ---")
            for line in content.splitlines():
                print(f"    {line}")
        elif name_lower.endswith(".bin"):
            raw = file_path.read_bytes()
            hex_preview = raw[:64].hex()
            suffix = f" ... ({len(raw)} bajtów łącznie)" if len(raw) > 64 else ""
            print(f"\n    --- Podgląd binarny {member.name} ---")
            print(f"    Hex: {hex_preview}{suffix}")


def extract_ab_file(ab_path: Path, output_dir: Path) -> None:
    """Parsuje nagłówek .ab, dekompresuje zlib i wypakowuje archiwum tar."""
    if not ab_path.is_file():
        print(f"[-] Błąd: Plik '{ab_path}' nie istnieje.")
        return

    with ab_path.open("rb") as f:
        header: list[str] = []
        for _ in range(4):
            line = f.readline()
            if not line:
                break
            header.append(line.decode("utf-8", errors="replace").strip())
        payload = f.read()

    if len(header) < 4 or header[0] != "ANDROID BACKUP":
        print(f"[-] Nieprawidłowy nagłówek pliku .ab: {header}")
        return

    version, compressed, encryption = header[1], header[2], header[3]
    print(f"[*] Nagłówek .ab: wersja={version}, kompresja={compressed}, szyfrowanie={encryption}")

    if encryption != "none":
        print(f"[-] Plik jest zaszyfrowany ({encryption}). Skrypt obsługuje wyłącznie kopie bez hasła (none).")
        return

    if not payload:
        print("[!] Archiwum nie zawiera danych (pusty kontener – aplikacja prawdopodobnie ma allowBackup=\"false\").")
        return

    try:
        tar_bytes = zlib.decompress(payload) if compressed == "1" else payload
    except zlib.error as exc:
        print(f"[-] Błąd dekompresji zlib (archiwum puste lub uszkodzone): {exc}")
        return

    output_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(tar_bytes)) as tar:
        members = tar.getmembers()
        if not members:
            print("[!] Archiwum jest puste (0 plików).")
            print('    Prawdopodobna przyczyna: allowBackup="false" lub brak reguł <device-transfer>.')
            return

        try:
            tar.extractall(path=output_dir, filter="data")
        except TypeError:
            tar.extractall(path=output_dir)

        print(f"[+] Wyekstrahowano {len(members)} elementów do: {output_dir.resolve()}")
        for m in members:
            print(f"    - {m.name} ({m.size} bajtów)")
        preview_extracted_files(output_dir, members)


def print_backup_logcat(adb: str, package_name: str) -> None:
    """Wyświetla ostatnie wpisy BackupManagerService z Logcat dla badanego pakietu."""
    result = subprocess.run(
        [adb, "logcat", "-d", "-s", "BackupManagerService"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    relevant = [
        line for line in result.stdout.splitlines()
        if package_name in line or "Adb backup" in line or "backup" in line.lower()
    ][-8:]

    if relevant:
        print("\n[*] Ostatnie wpisy Logcat (BackupManagerService):")
        for line in relevant:
            print(f"    {line}")


def process_variant(adb: str, variant: str) -> None:
    package_name = PACKAGES[variant]
    ab_path = BACKUPS_DIR / f"backup_{variant}.ab"
    output_dir = BACKUPS_DIR / f"extracted_{variant}"

    run_adb_backup(adb, package_name, ab_path)
    extract_ab_file(ab_path, output_dir)
    print_backup_logcat(adb, package_name)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="M09: Tworzenie i ekstrakcja kopii zapasowych Androida (adb backup + rozpakowanie .ab)."
    )
    parser.add_argument(
        "target",
        nargs="?",
        default="vulnerable",
        help="Wariant ('vulnerable' albo 'secure') lub ścieżka do istniejącego pliku .ab (domyślnie: vulnerable).",
    )
    args = parser.parse_args()
    target = args.target

    if target in PACKAGES:
        adb = resolve_adb()
        ensure_connected_device(adb)
        process_variant(adb, target)
        return 0

    ab_path = Path(target)
    output_dir = ab_path.parent / f"extracted_{ab_path.stem}"
    extract_ab_file(ab_path, output_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
