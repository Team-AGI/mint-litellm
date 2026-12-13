import json
import tempfile
import unittest
from pathlib import Path

from scaffold import BASE, CATALOG, DATA, REPLACE, REPLACE_FILES, scaffold

REPO = Path(__file__).resolve().parents[3]


class ScaffoldTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)

    def test_default_creates_only_guidance(self):
        output = self.folder / "default"
        scaffold(REPO, output, "default", [])
        self.assertEqual({path.name for path in output.iterdir()}, {"README.md"})

    def test_overlay_copies_only_the_selected_rule_and_empty_data_patch(self):
        output = self.folder / "overlay"
        requested = Path("bundle/mint/policy.rego")
        original = REPO / BASE / requested
        expected = original.read_bytes()
        scaffold(REPO, output, "overlay", [requested])
        self.assertEqual((output / requested).read_bytes(), expected)
        self.assertEqual(json.loads((output / DATA).read_bytes()), {})
        self.assertEqual(
            {p.relative_to(output) for p in output.rglob("*") if p.is_file()},
            {requested, DATA, Path("README.md")},
        )
        (output / requested).write_bytes(b"edited candidate\n")
        self.assertEqual(original.read_bytes(), expected)

    def test_replace_contains_decision_context_data_catalog_and_rego_test(self):
        output = self.folder / "replace"
        scaffold(REPO, output, "replace", [])
        self.assertEqual(
            {p.relative_to(output) for p in output.rglob("*") if p.is_file()},
            {*REPLACE_FILES, Path("README.md")},
        )
        for path in REPLACE_FILES:
            self.assertEqual((output / path).read_bytes(), (REPO / REPLACE / path).read_bytes())

    def test_existing_output_is_preserved_and_invalid_input_creates_no_folder(self):
        output = self.folder / "existing"
        output.mkdir()
        (output / "keep.txt").write_bytes(b"keep")
        with self.assertRaises(FileExistsError):
            scaffold(REPO, output, "replace", [])
        self.assertEqual({p.name for p in output.iterdir()}, {"keep.txt"})
        self.assertEqual((output / "keep.txt").read_bytes(), b"keep")
        missing = self.folder / "invalid"
        for path in (Path("bundle/mint/../../other.rego"), Path("bundle/mint/meta/data.json")):
            with self.assertRaises(ValueError):
                scaffold(REPO, missing, "overlay", [path])
            self.assertFalse(missing.exists())

    def test_generation_cannot_write_into_the_shipped_bundle(self):
        data = self.folder / BASE / DATA
        data.parent.mkdir(parents=True)
        data.write_bytes(b"{}\n")
        (self.folder / BASE / CATALOG).write_bytes(b"{}\n")
        target = data.parent / "candidate"
        with self.assertRaises(ValueError):
            scaffold(self.folder, target, "overlay", [])
        self.assertFalse(target.exists())


if __name__ == "__main__":
    unittest.main()
