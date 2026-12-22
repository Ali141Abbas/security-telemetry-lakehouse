"""Download the OTRF Security-Datasets listed in config/datasets.yaml.

For each dataset id this fetches:
  data/metadata/<id>.yaml   the metadata (title, ATT&CK technique, file links)
  data/raw/<id>/<file>.zip  the host log archive (zipped JSON, one event per line)

Files already on disk are re-verified and skipped, so the script is safe to re-run.

Supply-chain safety:
  * HTTPS only, and only from hosts in `allowed_hosts` (the metadata file names the
    archive URL, so a tampered metadata file cannot redirect the download).
  * Downloads are capped in size, and redirects to other hosts are refused.
  * Every archive must match the SHA-256 pinned in the config, or it is deleted.

Usage:  python -m ingestion.download [--print-hashes]
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import sys
from pathlib import Path
from urllib.parse import urlparse

import requests
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = REPO_ROOT / "config" / "datasets.yaml"
DATA_DIR = REPO_ROOT / "data"
METADATA_DIR = DATA_DIR / "metadata"
RAW_DIR = DATA_DIR / "raw"

MAX_DOWNLOAD_BYTES = 200 * 1024 * 1024   # largest OTRF host archive is a few MB
MAX_METADATA_BYTES = 1 * 1024 * 1024

log = logging.getLogger("download")


class UnsafeDownloadError(RuntimeError):
    """Raised for a disallowed URL, an oversized file or a checksum mismatch."""


def load_config(path: Path = CONFIG_PATH) -> dict:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def check_url(url: str, allowed_hosts: list[str]) -> str:
    parsed = urlparse(url)
    if parsed.scheme != "https" or parsed.hostname not in allowed_hosts:
        raise UnsafeDownloadError(f"refusing to download {url!r}: only https from {allowed_hosts}")
    return url


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify(path: Path, expected: str | None) -> str:
    """Check a file against its pinned SHA-256. Deletes it on mismatch."""
    actual = sha256_of(path)
    if expected and actual != expected.lower():
        path.unlink(missing_ok=True)
        raise UnsafeDownloadError(f"{path.name}: SHA-256 {actual} does not match pinned {expected}; file deleted")
    return actual


def host_zip_url(metadata: dict) -> str | None:
    """Return the first host-log .zip link from a dataset's metadata, if any."""
    for item in metadata.get("files") or []:
        link = item.get("link", "")
        if str(item.get("type", "")).lower() == "host" and link.endswith(".zip"):
            return link
    return None


def fetch(url: str, dest: Path, session: requests.Session, allowed_hosts: list[str],
          max_bytes: int = MAX_DOWNLOAD_BYTES) -> bool:
    """Stream an allowed URL to dest. Returns False when dest already existed."""
    check_url(url, allowed_hosts)
    if dest.exists() and dest.stat().st_size > 0:
        return False
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    with session.get(url, stream=True, timeout=60, allow_redirects=False) as resp:
        resp.raise_for_status()  # a 3xx is not followed: it raises below instead
        if resp.status_code != 200:
            raise UnsafeDownloadError(f"unexpected HTTP {resp.status_code} for {url}")
        size = 0
        with tmp.open("wb") as fh:
            for chunk in resp.iter_content(chunk_size=1 << 16):
                size += len(chunk)
                if size > max_bytes:
                    fh.close()
                    tmp.unlink(missing_ok=True)
                    raise UnsafeDownloadError(f"{url} is larger than {max_bytes} bytes")
                fh.write(chunk)
    tmp.replace(dest)  # atomic: no half-written files if interrupted
    return True


def download_all(config: dict | None = None, print_hashes: bool = False) -> list[Path]:
    config = config or load_config()
    base = config["source_base_url"].rstrip("/")
    allowed = config.get("allowed_hosts") or []
    archives: list[Path] = []
    with requests.Session() as session:
        for entry in config["datasets"]:
            ds_id = entry["id"]
            meta_path = METADATA_DIR / f"{ds_id}.yaml"
            new = fetch(f"{base}/_metadata/{ds_id}.yaml", meta_path, session, allowed, MAX_METADATA_BYTES)
            metadata = yaml.safe_load(meta_path.read_text(encoding="utf-8"))

            url = host_zip_url(metadata)
            if not url:
                log.warning("%s has no host .zip file; skipping", ds_id)
                continue
            zip_path = RAW_DIR / ds_id / Path(urlparse(url).path).name
            new |= fetch(url, zip_path, session, allowed)
            digest = verify(zip_path, None if print_hashes else entry.get("sha256"))
            if not entry.get("sha256") and not print_hashes:
                raise UnsafeDownloadError(f"{ds_id} has no pinned sha256 in {CONFIG_PATH.name}")
            archives.append(zip_path)
            log.info("%-20s %-45s %s%s", ds_id, metadata.get("title", "")[:45],
                     "downloaded" if new else "cached", f"  sha256: {digest}" if print_hashes else "  ✓ verified")
    return archives


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Download and verify OTRF datasets.")
    parser.add_argument("--print-hashes", action="store_true",
                        help="print SHA-256 of each archive instead of enforcing pins (for adding datasets)")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    archives = download_all(print_hashes=args.print_hashes)
    total = sum(p.stat().st_size for p in archives) / 1e6
    log.info("\n%d archives ready in %s (%.1f MB compressed)", len(archives), RAW_DIR, total)
    return 0


if __name__ == "__main__":
    sys.exit(main())
