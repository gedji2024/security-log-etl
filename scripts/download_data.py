"""Download the public files and verify their SHA-256. Files already verified are skipped."""

import hashlib
import shutil
import tarfile
import urllib.request

from securitylog.config import RAW_DIR, SOURCES


def main() -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    for source in SOURCES.values():
        is_archive = ".tar.gz" in source.url
        target = RAW_DIR / (source.file_name + ".tar.gz" if is_archive else source.file_name)
        if not target.exists():
            print("downloading", source.url)
            partial = target.with_suffix(".part")
            with urllib.request.urlopen(source.url, timeout=60) as response:
                with partial.open("wb") as file:
                    shutil.copyfileobj(response, file)
            partial.rename(target)
        with target.open("rb") as file:
            digest = hashlib.file_digest(file, "sha256").hexdigest()
        if digest != source.sha256:
            raise SystemExit(f"{target}: unexpected SHA-256 {digest}; delete it and try again")
        if is_archive and not (RAW_DIR / source.file_name).exists():
            with tarfile.open(target) as archive:
                archive.extract(source.file_name, RAW_DIR, filter="data")
        print("ok", source.file_name)


if __name__ == "__main__":
    main()
