"""Download the OTRF Security-Datasets listed in config/datasets.yaml.

For each dataset id this fetches:
  data/metadata/<id>.yaml   the metadata (title, ATT&CK technique, file links)
  data/raw/<id>/<file>.zip  the host log archive (zipped JSON, one event per line)

Files already on disk are skipped, so the script is safe to re-run.

Usage:  python -m ingestion.download
"""

from __future__ import annotations

import logging
import sys
from pathlib import Path

import requests
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = REPO_ROOT / "config" / "datasets.yaml"
DATA_DIR = REPO_ROOT / "data"
METADATA_DIR = DATA_DIR / "metadata"
RAW_DIR = DATA_DIR / "raw"

log = logging.getLogger("download")


def load_config(path: Path = CONFIG_PATH) -> dict:
    with path.open(encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def host_zip_url(metadata: dict) -> str | None:
    """Return the first host-log .zip link from a dataset's metadata, if any."""
    for item in metadata.get("files") or []:
        link = item.get("link", "")
        if str(item.get("type", "")).lower() == "host" and link.endswith(".zip"):
            return link
    return None


def fetch(url: str, dest: Path, session: requests.Session) -> bool:
    """Stream url to dest. Returns False when dest already existed."""
    if dest.exists() and dest.stat().st_size > 0:
        return False
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    with session.get(url, stream=True, timeout=60) as resp:
        resp.raise_for_status()
        with tmp.open("wb") as fh:
            for chunk in resp.iter_content(chunk_size=1 << 16):
                fh.write(chunk)
    tmp.replace(dest)  # atomic: no half-written files if interrupted
    return True


def download_all(config: dict | None = None) -> list[Path]:
    config = config or load_config()
    base = config["source_base_url"].rstrip("/")
    archives: list[Path] = []
    with requests.Session() as session:
        for entry in config["datasets"]:
            ds_id = entry["id"]
            meta_path = METADATA_DIR / f"{ds_id}.yaml"
            new = fetch(f"{base}/_metadata/{ds_id}.yaml", meta_path, session)
            metadata = yaml.safe_load(meta_path.read_text(encoding="utf-8"))

            url = host_zip_url(metadata)
            if not url:
                log.warning("%s has no host .zip file; skipping", ds_id)
                continue
            zip_path = RAW_DIR / ds_id / url.rsplit("/", 1)[-1]
            new |= fetch(url, zip_path, session)
            archives.append(zip_path)
            log.info("%-20s %-45s %s", ds_id, metadata.get("title", "")[:45],
                     "downloaded" if new else "cached")
    return archives


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    archives = download_all()
    total = sum(p.stat().st_size for p in archives) / 1e6
    log.info("\n%d archives ready in %s (%.1f MB compressed)", len(archives), RAW_DIR, total)
    return 0


if __name__ == "__main__":
    sys.exit(main())
