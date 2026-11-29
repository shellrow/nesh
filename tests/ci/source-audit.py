"""Verify locked dependency metadata and production network-provider subprocess boundaries."""
import json
from pathlib import Path
import re
import subprocess

root = Path(__file__).resolve().parents[2]
metadata = json.loads(subprocess.check_output(["cargo", "metadata", "--format-version", "1", "--locked"], cwd=root))
providers = {"netdev", "netroute", "netsock"}
pattern = re.compile(r"\b(?:Command\s*::\s*new|posix_spawnp?|exec[lv]p?e?|popen|system|CreateProcess[AW]?)\s*\(")
for package in metadata["packages"]:
    if not package.get("license") and not package.get("license_file"):
        raise ValueError("Missing license declaration: " + package["name"])
    name = package["name"]
    if name == "nesh":
        dirs = [root / "src"]
    elif name in providers:
        source = Path(package["manifest_path"]).parent
        dirs = [source / "src", source / "native"]
    else:
        continue
    for directory in dirs:
        for path in directory.rglob("*"):
            if path.suffix not in {".rs", ".c", ".h", ".cc", ".m"}:
                continue
            source_text = path.read_text(encoding="utf-8")
            match = pattern.search(source_text)
            if match:
                raise ValueError(f"Review process creation in {name}/{path.relative_to(directory)}: {match.group()}")
print(f"Verified provider source audit and license metadata for {len(metadata['packages'])} locked packages")
