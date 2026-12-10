"""Exercise SBOM generation and checking in a disposable Git checkout."""

import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
FILES = ("azuredeploy.json", "favicon.ico", "index.html", "tools/generate_sbom.py")
SBOM = "cyclonedx-sbom.json"
INTEGRITY = base64.b64encode(bytes(range(48))).decode("ascii")
PAGE = (
    '<link rel="stylesheet" href="https://maxcdn.bootstrapcdn.com/bootstrap/3.3.6/css/bootstrap.min.css"'
    f' integrity="sha384-{INTEGRITY}" crossorigin="anonymous">'
    '<div><img src="https://pixabay.com/example.jpg"></div>'
)


class SBOMTest(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.repo = Path(scratch.name)
        (self.repo / "tools").mkdir()
        for name in ("azuredeploy.json", "favicon.ico", "tools/generate_sbom.py"):
            shutil.copyfile(ROOT / name, self.repo / name)
        (self.repo / "index.html").write_text(PAGE, encoding="utf-8")
        self.git("init", "-q")
        self.git("add", *FILES)

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.repo, check=True, capture_output=True)

    def run_generator(self, *args):
        return subprocess.run(
            [sys.executable, "tools/generate_sbom.py", *args],
            cwd=self.repo, capture_output=True, text=True,
        )

    def generate(self):
        result = self.run_generator()
        self.assertEqual(result.returncode, 0, result.stderr)
        return (self.repo / SBOM).read_bytes()

    def assert_rejected(self, result, reason):
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(reason, result.stderr)

    def test_fresh_inventory_records_declared_resources_and_file_integrity(self):
        document = self.generate()
        self.assertEqual(self.generate(), document)
        self.git("add", SBOM)
        result = self.run_generator("--check")
        self.assertEqual(result.returncode, 0, result.stderr)
        expected = json.loads(document)
        self.assertEqual(expected["specVersion"], "1.6")
        components = {component["bom-ref"]: component for component in expected["components"]}
        for name in FILES[:3]:
            digest = hashlib.sha256((self.repo / name).read_bytes()).hexdigest()
            self.assertEqual(components[f"file:{name}"]["hashes"], [{"alg": "SHA-256", "content": digest}])
        library = components["pkg:npm/bootstrap@3.3.6"]
        integrity = base64.b64decode(INTEGRITY).hex()
        self.assertEqual(library["version"], "3.3.6")
        self.assertNotIn("hashes", library)
        self.assertEqual(library["externalReferences"][0]["hashes"], [{"alg": "SHA-384", "content": integrity}])
        image = next(component for component in components.values() if component["bom-ref"].startswith("https://"))
        self.assertEqual(image["name"], "example.jpg")
        self.assertNotIn("hashes", image)

    def test_missing_untracked_and_tampered_inventory_fail(self):
        self.assert_rejected(self.run_generator("--check"), "Missing tracked")
        self.generate()
        self.assert_rejected(self.run_generator("--check"), "Missing tracked")
        self.git("add", SBOM)
        (self.repo / SBOM).unlink()
        self.assert_rejected(self.run_generator("--check"), "Expected a regular file")
        (self.repo / SBOM).write_text("{}\n", encoding="utf-8")
        self.assert_rejected(self.run_generator("--check"), "Stale")

    def test_declaration_and_local_file_changes_require_regeneration(self):
        self.generate()
        self.git("add", SBOM)
        page = self.repo / "index.html"
        page.write_text(page.read_text(encoding="utf-8").replace("3.3.6", "3.3.7"), encoding="utf-8")
        self.assert_rejected(self.run_generator("--check"), "Stale")
        self.assertIn(b"pkg:npm/bootstrap@3.3.7", self.generate())
        (self.repo / "favicon.ico").write_bytes(b"new favicon")
        self.assert_rejected(self.run_generator("--check"), "Stale")

    def test_unknown_tracked_input_and_unsupported_html_are_rejected(self):
        manifest = self.repo / "package.json"
        manifest.write_text("{}\n", encoding="utf-8")
        self.git("add", "package.json")
        self.assert_rejected(self.run_generator(), "Classify new tracked files")
        self.git("rm", "-f", "package.json")
        page = self.repo / "index.html"
        original = page.read_text(encoding="utf-8")
        for addition in ('<script src="new.js"></script>', '<div style="background:url(new.png)"></div>'):
            with self.subTest(addition=addition):
                page.write_text(original + addition, encoding="utf-8")
                self.assert_rejected(self.run_generator(), "Unsupported markup")
        page.write_text(original.replace("sha384-", "sha256-"), encoding="utf-8")
        self.assert_rejected(self.run_generator(), "Expected SHA-384 integrity")


if __name__ == "__main__":
    unittest.main()
