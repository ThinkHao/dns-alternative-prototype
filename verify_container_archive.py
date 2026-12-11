"""Validate the platform and config digest in a docker-save archive."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tarfile
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("expected_platform", choices=("linux/amd64", "linux/arm64"))
    args = parser.parse_args()

    try:
        with tarfile.open(args.archive, mode="r:*") as image_archive:
            manifest_file = image_archive.extractfile("manifest.json")
            if manifest_file is None:
                raise ValueError("manifest.json is missing")
            manifest = json.load(manifest_file)
            if len(manifest) != 1:
                raise ValueError(f"expected one image, found {len(manifest)}")

            config_file = image_archive.extractfile(manifest[0]["Config"])
            if config_file is None:
                raise ValueError("image config is missing")
            config_bytes = config_file.read()

        config = json.loads(config_bytes)
        actual_platform = f"{config.get('os')}/{config.get('architecture')}"
        if actual_platform != args.expected_platform:
            raise ValueError(f"expected {args.expected_platform}, archive contains {actual_platform}")
    except (OSError, KeyError, ValueError, json.JSONDecodeError, tarfile.TarError) as exc:
        print(f"Invalid container archive: {exc}", file=sys.stderr)
        return 1

    image_id = f"sha256:{hashlib.sha256(config_bytes).hexdigest()}"
    print(f"Verified {actual_platform}: {image_id}", file=sys.stderr)
    print(image_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
