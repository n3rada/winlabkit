# winlabkit/core/media.py

"""Parse installation media links and product keys from massgrave.dev."""

from __future__ import annotations

# Built-in imports
import gzip
import hashlib
import re
import sqlite3
import ssl
import time
import urllib.request
from dataclasses import dataclass
from typing import TYPE_CHECKING

# External library imports
from loguru import logger
from lxml import html

# Local application/library specific imports
from .config import app_directory

if TYPE_CHECKING:
    from pathlib import Path

MASSGRAVE_BASE = "https://massgrave.dev"
MAS_URL = "https://get.activated.win"

MAS_METHODS = frozenset({"HWID", "KMS38", "Ohook", "TSforge"})

MEDIA_PAGES: dict[str, str] = {
    "windows-11": "windows_11_links",
    "windows-10": "windows_10_links",
    "windows-ltsc": "windows_ltsc_links",
    "windows-arm": "windows_arm_links",
    "windows-server": "windows-server-links",
    "windows-8.1": "windows_8.1_links",
    "windows-8": "windows_8_links",
    "windows-7": "windows_7_links",
}

_KEY_RE = re.compile(r"[A-Z0-9]{5}(?:-[A-Z0-9]{5}){4}")


@dataclass(frozen=True, slots=True)
class IsoLink:
    """One downloadable ISO with its mirror URL and filename."""

    url: str
    filename: str
    language: str
    edition: str


@dataclass(frozen=True, slots=True)
class ProductKey:
    """A product key scraped from massgrave.dev."""

    product: str
    key: str


def _fetch_html(path: str) -> str:
    """Fetch one massgrave.dev page and return its HTML body."""
    url = f"{MASSGRAVE_BASE}/{path}"
    context = ssl.create_default_context()
    request = urllib.request.Request(url, headers={"User-Agent": "winlabkit"})
    with urllib.request.urlopen(request, context=context, timeout=30) as response:
        return response.read().decode("utf-8")


def _language_from_filename(filename: str) -> str:
    """Extract the language tag from a Microsoft ISO filename."""
    match = re.match(r"([a-z]{2}(?:-[a-z]{2})?)_", filename)
    return match[1] if match else "unknown"


def _edition_from_filename(filename: str) -> str:
    """Extract the edition label from a Microsoft ISO filename."""
    lower = filename.lower()
    if "iot_enterprise_ltsc" in lower:
        return "IoT Enterprise LTSC"
    if "iot_enterprise" in lower:
        return "IoT Enterprise"
    if "enterprise_ltsc" in lower:
        return "Enterprise LTSC"
    if "consumer" in lower:
        return "Consumer"
    if "business" in lower:
        return "Business"
    if "enterprise" in lower:
        return "Enterprise"
    if "server" in lower:
        return "Server"
    return "Unknown"


def fetch_iso_links(page: str) -> list[IsoLink]:
    r"""Fetch ISO download links from a massgrave.dev media page.

    Args:
        page: Page key from ``MEDIA_PAGES`` (e.g. ``"windows-11"``).

    Returns:
        Parsed ISO entries sorted by edition then language.

    Raises:
        ValueError: Unknown page key.
    """
    slug = MEDIA_PAGES.get(page)
    if not slug:
        raise ValueError(f"Unknown Media Page {page!r}; Use One Of {', '.join(sorted(MEDIA_PAGES))}")
    logger.info("Fetching ISO Links From {}/{}", MASSGRAVE_BASE, slug)
    tree = html.fromstring(_fetch_html(slug))
    anchors = tree.xpath('//a[contains(@href, "zerofs.link")]')
    links: list[IsoLink] = []
    for anchor in anchors:
        url = anchor.get("href", "")
        text = (anchor.text_content() or "").strip()
        if not text.endswith(".iso"):
            continue
        links.append(
            IsoLink(
                url=url,
                filename=text,
                language=_language_from_filename(text),
                edition=_edition_from_filename(text),
            )
        )
    links.sort(key=lambda link: (link.edition, link.language))
    return links


def fetch_keys(*, product: str | None = None) -> list[ProductKey]:
    """Fetch product keys from massgrave.dev.

    Args:
        product: Case-insensitive substring filter (e.g. ``"sql"``, ``"visual"``).
            ``None`` returns all keys.

    Returns:
        Parsed keys in page order.
    """
    logger.info("Fetching Product Keys From {}/unsupported_products_activation", MASSGRAVE_BASE)
    tree = html.fromstring(_fetch_html("unsupported_products_activation"))
    keys: list[ProductKey] = []
    for row in tree.xpath("//tr"):
        cells = row.xpath(".//td")
        if len(cells) < 2:
            continue
        product_text = cells[0].text_content().strip()
        key_text = cells[1].text_content().strip()
        if not product_text or not key_text:
            continue
        key_match = _KEY_RE.search(key_text)
        if not key_match:
            continue
        if product and product.lower() not in product_text.lower():
            continue
        keys.append(ProductKey(product=product_text, key=key_match[0]))
    return keys


def _format_bytes(n: int) -> str:
    """Format a byte count as a human-readable string."""
    if n >= 1024**3:
        return f"{n / 1024**3:.1f} GB"
    if n >= 1024**2:
        return f"{n / 1024**2:.1f} MB"
    if n >= 1024:
        return f"{n / 1024:.1f} KB"
    return f"{n} B"


def download_file(
    url: str,
    destination: Path,
    *,
    max_bytes: int = 10 * 1024**3,
    min_bytes: int = 0,
    chunk_size: int = 1024 * 1024,
) -> dict[str, str | int]:
    """Stream-download a file from a URL with progress reporting.

    Args:
        url: Direct or redirect URL.
        destination: New local file.
        max_bytes: Reject files larger than this.
        min_bytes: Reject files smaller than this after download completes.
        chunk_size: Read buffer size.

    Returns:
        URL, filename, size in bytes, and local path.

    Raises:
        FileExistsError: The destination already exists.
        ValueError: The file exceeds *max_bytes* or is smaller than *min_bytes*.
    """
    if not url.startswith(("https://", "http://")):
        raise ValueError("Only https And http URLs Are Allowed")
    destination = destination.expanduser().absolute()
    if destination.exists():
        raise FileExistsError("Download Destination Already Exists")
    destination.parent.mkdir(parents=True, exist_ok=True)
    context = ssl.create_default_context()
    request = urllib.request.Request(url, headers={"User-Agent": "winlabkit"})
    try:
        with urllib.request.urlopen(request, context=context, timeout=60) as response:
            total = int(response.headers.get("Content-Length", 0))
            if total > max_bytes:
                raise ValueError(f"File Is {total} Bytes, Exceeding The {max_bytes} Byte Limit")
            size_label = _format_bytes(total) if total else "Unknown Size"
            logger.info("Downloading {} ({})", destination.name, size_label)
            downloaded = 0
            t0 = time.monotonic()
            last_report = t0
            with destination.open("wb") as fh:
                while chunk := response.read(chunk_size):
                    downloaded += len(chunk)
                    if downloaded > max_bytes:
                        raise ValueError("Download Exceeds The Size Limit")
                    fh.write(chunk)
                    now = time.monotonic()
                    if now - last_report >= 5:
                        elapsed = now - t0
                        speed = downloaded / elapsed if elapsed > 0 else 0
                        parts = [_format_bytes(downloaded)]
                        if total:
                            parts.append(f"{downloaded * 100 // total}%")
                        parts.append(f"{_format_bytes(int(speed))}/s")
                        if total and speed > 0:
                            remaining = (total - downloaded) / speed
                            parts.append(f"~{int(remaining)}s left")
                        logger.info("Progress: {}", " | ".join(parts))
                        last_report = now
        if downloaded < min_bytes:
            raise ValueError(
                f"Download Is Only {_format_bytes(downloaded)}, Expected At Least {_format_bytes(min_bytes)}"
            )
        elapsed = time.monotonic() - t0
        speed = downloaded / elapsed if elapsed > 0 else 0
        logger.info(
            "Download Complete: {} In {:.0f}s ({}/s)",
            _format_bytes(downloaded),
            elapsed,
            _format_bytes(int(speed)),
        )
    except BaseException:
        destination.unlink(missing_ok=True)
        raise
    return {
        "url": url,
        "filename": destination.name,
        "bytes": downloaded,
        "path": str(destination),
    }


_MVS_DB_URL = "https://awuctl.github.io/mvs/mvs.sqlite.gz"
_MVS_DB_MAX_AGE = 7 * 24 * 3600


def _mvs_db_path() -> Path:
    """Return the path to the cached MVS hash database."""
    from pathlib import Path

    return Path(app_directory("cache") / "mvs.sqlite")


def _refresh_mvs_db() -> Path:
    """Download or refresh the MVS hash database if stale.

    The database is re-downloaded when older than ``_MVS_DB_MAX_AGE`` seconds.

    Returns:
        Path to the local SQLite file.
    """
    db_path = _mvs_db_path()
    if db_path.exists():
        age = time.time() - db_path.stat().st_mtime
        if age < _MVS_DB_MAX_AGE:
            return db_path
    logger.info("Downloading MVS Hash Database")
    db_path.parent.mkdir(parents=True, exist_ok=True)
    context = ssl.create_default_context()
    request = urllib.request.Request(_MVS_DB_URL, headers={"User-Agent": "winlabkit"})
    with urllib.request.urlopen(request, context=context, timeout=30) as response:
        compressed = response.read()
    db_path.write_bytes(gzip.decompress(compressed))
    logger.info("MVS Database Cached: {}", db_path)
    return db_path


def lookup_iso_hash(filename: str) -> tuple[str, str] | None:
    """Look up the hash for an ISO filename from the MVS database.

    Args:
        filename: Exact ISO filename (e.g.
            ``en-us_windows_11_business_editions_...iso``).

    Returns:
        ``(algorithm, hex_digest)`` tuple (e.g. ``("sha256", "6225BF...")``),
        or ``None`` when the filename is not in the database.
    """
    try:
        db_path = _refresh_mvs_db()
    except Exception as exc:
        logger.warning("Could Not Fetch MVS Hash Database: {}", exc)
        return None
    try:
        with sqlite3.connect(f"file:{db_path}?mode=ro", uri=True) as conn:
            row = conn.execute("SELECT sha2, sha1 FROM files WHERE name = ?", (filename,)).fetchone()
            if not row:
                return None
            if row[0]:
                return ("sha256", row[0].upper())
            if row[1]:
                return ("sha1", row[1].upper())
            return None
    except sqlite3.Error as exc:
        logger.warning("MVS Database Query Failed: {}", exc)
        return None


def verify_iso(path: Path, expected_hash: str, algorithm: str = "sha256") -> bool:
    """Verify a downloaded ISO against its expected hash.

    Args:
        path: Path to the ISO file.
        expected_hash: Expected uppercase hex digest.
        algorithm: Hash algorithm name (``"sha256"`` or ``"sha1"``).

    Returns:
        ``True`` when the hash matches.

    Raises:
        ValueError: Hash mismatch — the file is corrupt or tampered.
    """
    logger.info("Verifying ISO Integrity ({}): {}", algorithm.upper(), path.name)
    hasher = hashlib.new(algorithm)
    with path.open("rb") as fh:
        while chunk := fh.read(1024 * 1024):
            hasher.update(chunk)
    actual = hasher.hexdigest().upper()
    expected = expected_hash.upper()
    if actual != expected:
        raise ValueError(
            f"ISO Hash Mismatch For {path.name}: "
            f"Expected {algorithm.upper()} {expected}, Got {actual}. "
            f"The File May Be Corrupt Or Tampered With"
        )
    logger.info("ISO Integrity Verified: {} {}", algorithm.upper(), actual[:16] + "...")
    return True


def _resolve_zerofs(url: str) -> str:
    """Resolve a zerofs.link URL to its direct download URL via stealth browser."""
    try:
        from .stealth import resolve_zerofs_url
    except ImportError:
        raise ImportError(
            "The 'headless' Extra Is Required For Automatic ISO Downloads. "
            "Install It With: uv sync --extra headless -- Or Download The ISO "
            "Manually And Pass It With --iso"
        ) from None
    return resolve_zerofs_url(url)


def images_directory(override: Path | None = None) -> Path:
    """Return the ISO cache directory, creating it if needed.

    Args:
        override: Explicit directory to use instead of the default cache.

    Returns:
        The selected directory, guaranteed to exist.
    """
    path = override if override is not None else app_directory("cache") / "images"
    path.mkdir(parents=True, exist_ok=True)
    return path


def cached_iso(edition: str, language: str = "en-us", *, cache_dir: Path | None = None) -> Path | None:
    """Find a cached ISO matching the edition and language.

    The match is case-insensitive against the filename produced by
    :func:`_language_from_filename` and :func:`_edition_from_filename`.

    Args:
        edition: Page key from ``MEDIA_PAGES`` (e.g. ``"windows-server"``).
        language: Language tag such as ``"en-us"``.
        cache_dir: Explicit cache directory; defaults to :func:`images_directory`.

    Returns:
        Path to the cached ``.iso`` file, or ``None`` when no match exists.
    """
    cache = images_directory(cache_dir)
    for candidate in sorted(cache.iterdir()):
        if candidate.suffix.lower() != ".iso" or not candidate.is_file():
            continue
        if _language_from_filename(candidate.name) != language:
            continue
        file_edition = _edition_from_filename(candidate.name).lower()
        # Map page keys to the edition labels produced by _edition_from_filename.
        edition_labels: dict[str, list[str]] = {
            "windows-11": ["consumer", "business"],
            "windows-10": ["consumer", "business"],
            "windows-ltsc": ["enterprise ltsc", "iot enterprise ltsc"],
            "windows-arm": ["consumer", "business"],
            "windows-server": ["server"],
            "windows-8.1": ["consumer", "business", "enterprise"],
            "windows-8": ["consumer", "business", "enterprise"],
            "windows-7": ["consumer", "business", "enterprise"],
        }
        labels = edition_labels.get(edition, [])
        if file_edition in labels:
            return candidate
    return None


def acquire_iso(edition: str, language: str = "en-us", *, cache_dir: Path | None = None) -> Path:
    """Return a cached ISO or download one to the cache.

    Fetches the link list from massgrave.dev, selects the best match for
    the given edition and language, and downloads it into
    :func:`images_directory`. A cached file is returned immediately.

    Args:
        edition: Page key from ``MEDIA_PAGES`` (e.g. ``"windows-server"``).
        language: Language tag such as ``"en-us"``.
        cache_dir: Explicit cache directory; defaults to :func:`images_directory`.

    Returns:
        Path to the cached ``.iso`` file.

    Raises:
        ValueError: No ISO matches the edition and language.
    """
    existing = cached_iso(edition, language, cache_dir=cache_dir)
    if existing is not None:
        logger.info("Using Cached ISO: {}", existing.name)
        return existing
    links = fetch_iso_links(edition)
    matches = [link for link in links if link.language == language]
    if not matches:
        raise ValueError(f"No ISO Found For Edition {edition!r} With Language {language!r}")
    # Prefer x64 architecture when multiple matches exist.
    x64 = [link for link in matches if "x64" in link.filename.lower() or "amd64" in link.filename.lower()]
    selected = x64[0] if x64 else matches[0]
    destination = images_directory(cache_dir) / selected.filename
    if destination.exists():
        logger.info("Using Cached ISO: {}", destination.name)
        return destination
    hash_entry = lookup_iso_hash(selected.filename)
    url = selected.url
    if "zerofs.link" in url:
        url = _resolve_zerofs(url)
    try:
        download_file(url, destination, min_bytes=100 * 1024 * 1024)
    except ValueError as exc:
        raise ValueError(
            f"{exc}; The Download Host May Require Browser Interaction. "
            f"Download the ISO manually and pass it with --iso"
        ) from exc
    if hash_entry:
        algorithm, expected_hash = hash_entry
        try:
            verify_iso(destination, expected_hash, algorithm)
        except ValueError:
            destination.unlink(missing_ok=True)
            raise
    else:
        logger.warning("No Hash Available For {}; Skipping Integrity Check", selected.filename)
    return destination
