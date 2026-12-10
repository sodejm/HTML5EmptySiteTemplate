"""Generate the CycloneDX inventory for the checked-out HTML template."""

import argparse
import base64
import binascii
import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
SBOM = "cyclonedx-sbom.json"
LOCAL_ASSETS = ("azuredeploy.json", "favicon.ico", "index.html")
KNOWN_FILES = {
    *LOCAL_ASSETS,
    SBOM,
    ".github/workflows/sbom.yml",
    "EULA_ENU.rtf",
    "Readme.md",
    "tests/test_sbom.py",
    "tools/generate_sbom.py",
}
BOOTSTRAP_URL = re.compile(
    r"https://maxcdn\.bootstrapcdn\.com/bootstrap/(?P<version>[0-9]+\.[0-9]+\.[0-9]+)/css/bootstrap\.min\.css"
)
IMAGE_URL = re.compile(r"https://pixabay\.com/[A-Za-z0-9_./-]+\.(?:jpg|jpeg|png|webp)")
STRUCTURAL_TAGS = {
    "blockquote", "cite", "div", "em", "footer", "h1", "h2", "h3", "li", "p", "ul"
}


def stylesheet(attributes):
    url = attributes["href"]
    match = BOOTSTRAP_URL.fullmatch(url)
    if not match or attributes["rel"] != "stylesheet":
        raise ValueError(f"Unsupported stylesheet: {url}")

    algorithm, _, value = attributes["integrity"].partition("-")
    try:
        digest = base64.b64decode(value, validate=True)
    except binascii.Error as error:
        raise ValueError("Invalid Bootstrap stylesheet integrity") from error
    if algorithm != "sha384" or len(digest) != 48 or attributes["crossorigin"] != "anonymous":
        raise ValueError("Expected SHA-384 integrity and anonymous CORS for the Bootstrap stylesheet")

    version = match["version"]
    purl = f"pkg:npm/bootstrap@{version}"
    return {
        "type": "library",
        "bom-ref": purl,
        "name": "bootstrap",
        "version": version,
        "purl": purl,
        "externalReferences": [{
            "type": "distribution",
            "url": url,
            "comment": "SHA-384 integrity declared in index.html for this stylesheet",
            "hashes": [{"alg": "SHA-384", "content": digest.hex()}],
        }],
    }


def image(attributes):
    url = attributes["src"]
    if not IMAGE_URL.fullmatch(url):
        raise ValueError(f"Unsupported image source: {url}")
    return {
        "type": "file",
        "bom-ref": url,
        "name": url.rsplit("/", 1)[-1],
        "externalReferences": [{"type": "distribution", "url": url}],
    }


class SiteMarkup(HTMLParser):
    def __init__(self):
        super().__init__()
        self.resources = {}

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        if len(attributes) != len(attrs) or any(value is None for value in attributes.values()):
            raise ValueError(f"Duplicate or valueless attributes on <{tag}>")

        if tag in STRUCTURAL_TAGS and attributes.keys() <= {"class", "id"}:
            return
        if tag == "link" and attributes.keys() == {"href", "rel", "integrity", "crossorigin"}:
            resource = stylesheet(attributes)
        elif tag in {"image", "img"} and "src" in attributes and attributes.keys() <= {"src", "alt", "class"}:
            resource = image(attributes)
        else:
            raise ValueError(f"Unsupported markup for inventory: <{tag}> with {sorted(attributes)}")

        ref = resource["bom-ref"]
        if ref in self.resources and self.resources[ref] != resource:
            raise ValueError(f"Conflicting declarations for {ref}")
        self.resources[ref] = resource


def file_component(name, contents):
    return {
        "type": "file",
        "bom-ref": f"file:{name}",
        "name": name,
        "hashes": [{"alg": "SHA-256", "content": hashlib.sha256(contents).hexdigest()}],
    }


def regular_file(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"Expected a regular file: {path.name}")
    return path.read_bytes()


def generate(check=False):
    tracked_files = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
    tracked = set(tracked_files.decode("utf-8").split("\0")) - {""}
    if tracked - KNOWN_FILES:
        raise ValueError(f"Classify new tracked files in the SBOM generator: {sorted(tracked - KNOWN_FILES)}")
    if set(LOCAL_ASSETS) - tracked:
        raise ValueError(f"Missing tracked template files: {sorted(set(LOCAL_ASSETS) - tracked)}")
    if check and SBOM not in tracked:
        raise ValueError(f"Missing tracked {SBOM}. Run python3 tools/generate_sbom.py and commit the result.")

    files = {name: regular_file(ROOT / name) for name in LOCAL_ASSETS}
    markup = SiteMarkup()
    markup.feed(files["index.html"].decode("utf-8"))
    markup.close()
    resources = [markup.resources[ref] for ref in sorted(markup.resources)]
    resource_refs = [resource["bom-ref"] for resource in resources]
    local_components = [file_component(name, contents) for name, contents in files.items()]
    application_ref = "application:HTML5EmptySiteTemplate"
    return {
        "$schema": "https://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": application_ref,
                "name": "HTML5EmptySiteTemplate",
                "externalReferences": [{
                    "type": "vcs",
                    "url": "https://github.com/sodejm/HTML5EmptySiteTemplate",
                }],
            },
        },
        "components": [*local_components, *resources],
        "dependencies": [
            {"ref": application_ref, "dependsOn": [component["bom-ref"] for component in local_components]},
            {"ref": "file:index.html", "dependsOn": resource_refs},
        ],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the tracked SBOM is current")
    args = parser.parse_args()
    target = ROOT / SBOM
    try:
        output = (json.dumps(generate(check=args.check), indent=2) + "\n").encode("utf-8")
        if args.check:
            if regular_file(target) != output:
                raise ValueError(f"Stale {SBOM}. Run python3 tools/generate_sbom.py and commit the result.")
        else:
            if target.is_symlink():
                raise ValueError(f"Expected a regular output file: {SBOM}")
            target.write_bytes(output)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"SBOM inventory error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
