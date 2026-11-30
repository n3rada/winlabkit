# winlabkit/cli/media.py

"""Browse installation media and look up product keys from massgrave.dev."""

from __future__ import annotations

# Built-in imports
from dataclasses import asdict
from typing import TYPE_CHECKING

# Local application/library specific imports
from ..core.media import download_file, fetch_iso_links, fetch_keys, images_directory

if TYPE_CHECKING:
    import argparse

    from .output import Output


def run_media(arguments: argparse.Namespace, out: Output) -> int:
    """List, download, or inspect cached Windows installation media."""
    destination = arguments.output
    if arguments.media_action == "list":
        links = fetch_iso_links(arguments.edition)
        language = getattr(arguments, "language", None)
        for link in links:
            if language and link.language != language:
                continue
            out.result(asdict(link), destination)
        return 0
    if arguments.media_action == "cache":
        cache = images_directory()
        for entry in sorted(cache.iterdir()):
            if entry.is_file() and entry.suffix.lower() == ".iso":
                out.result(
                    {"filename": entry.name, "bytes": entry.stat().st_size, "path": str(entry)},
                    destination,
                )
        return 0
    result = download_file(arguments.url, arguments.destination)
    out.result(result, destination)
    return 0


def run_keys(arguments: argparse.Namespace, out: Output) -> int:
    """Look up product keys from massgrave.dev."""
    destination = arguments.output
    keys = fetch_keys(product=arguments.product)
    for key in keys:
        out.result(asdict(key), destination)
    return 0
