import sys
import os
import zlib
import tarfile
import io

filename = sys.argv[1] if len(sys.argv) > 1 else "backup_vulnerable.ab"

if not os.path.exists(filename):
    print(f"[-] Błąd: Plik '{filename}' nie istnieje!")
    sys.exit(1)

with open(filename, "rb") as f:
    header_lines = 0
    while header_lines < 4:
        ch = f.read(1)
        if not ch:
            break
        if ch == b"\n":
            header_lines += 1

    compressed_data = f.read()

try:
    decompressed_data = zlib.decompress(compressed_data)
    output_dir = os.path.join(os.path.dirname(os.path.abspath(filename)), "extracted_backup")
    os.makedirs(output_dir, exist_ok=True)

    with tarfile.open(fileobj=io.BytesIO(decompressed_data)) as tar:
        members = tar.getmembers()
        if not members:
            print(f"[!] Uwaga: Archiwum jest puste (0 plików).")
            print(
                f"    Prawdopodobna przyczyna: aplikacja nie zezwala na kopię (allowBackup=false) lub brak uprawnień device-transfer."
            )
        else:
            try:
                tar.extractall(path=output_dir, filter="data")
            except TypeError:
                tar.extractall(path=output_dir)

            abs_path = os.path.abspath(output_dir)
            print(f"[+] Sukces! Wyekstrahowano {len(members)} elementów do katalogu:")
            print(f"    --> {abs_path}")
            for m in members:
                print(f"        - {m.name} ({m.size} bajtów)")
except Exception as e:
    print(f"[-] Błąd dekompresji / rozpakowywania: {e}")
