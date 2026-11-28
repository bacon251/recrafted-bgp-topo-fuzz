import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from bgptopofuzz.compiler import compile_path, validate_config_manifest
from bgptopofuzz.errors import ExperimentError
from bgptopofuzz.jsonutil import read_json


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "import-export-base.json"


class CompilerTests(unittest.TestCase):
    def test_compile_writes_complete_deterministic_artifacts(self):
        with tempfile.TemporaryDirectory() as temporary:
            first = Path(temporary) / "first"
            second = Path(temporary) / "second"
            left = compile_path(EXAMPLE, first)
            right = compile_path(EXAMPLE, second)
            self.assertEqual(left, right)
            names = {"materialized.json", "constraints.json", "fuzzer-binding.json"}
            self.assertEqual({path.name for path in first.iterdir()}, names)
            for name in names:
                self.assertEqual((first / name).read_bytes(), (second / name).read_bytes())
                self.assertNotIn(str(ROOT), (first / name).read_text(encoding="utf-8"))

    def test_nonempty_output_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "output"
            output.mkdir()
            sentinel = output / "keep.txt"
            sentinel.write_text("keep", encoding="utf-8")
            with self.assertRaisesRegex(ExperimentError, "not empty"):
                compile_path(EXAMPLE, output)
            self.assertEqual(sentinel.read_text(encoding="utf-8"), "keep")
            self.assertFalse((output / "materialized.json").exists())

    def test_validate_and_compile_cli(self):
        validated = subprocess.run(
            [sys.executable, "-m", "bgptopofuzz", "validate", str(EXAMPLE)],
            cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        self.assertEqual(validated.returncode, 0, validated.stderr)
        summary = json.loads(validated.stdout)
        self.assertEqual(summary["status"], "VALID")
        self.assertEqual(summary["rules"], 6)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "compiled"
            compiled = subprocess.run(
                [sys.executable, "-m", "bgptopofuzz", "compile", str(EXAMPLE),
                 "--output", str(output)],
                cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            self.assertEqual(json.loads(compiled.stdout)["seeds"], 3)
            self.assertEqual(read_json(output / "materialized.json")["experiment_sha256"],
                             summary["experiment_sha256"])

    def test_explicit_frr_version_is_bound_without_changing_topology(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "compiled"
            artifacts = compile_path(EXAMPLE, output, frr=True, frr_version="10.9.0-dev")
            manifest = validate_config_manifest(output, artifacts["materialized"])
            self.assertEqual(manifest["target_version"], "10.9.0-dev")
            baseline = compile_path(EXAMPLE, Path(temporary) / "base")
            self.assertEqual(artifacts["materialized"]["experiment_sha256"],
                             baseline["materialized"]["experiment_sha256"])
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(ExperimentError):
                compile_path(EXAMPLE, Path(temporary) / "compiled", frr_version="10.9.0-dev")

    def test_cli_rejects_invalid_json(self):
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "bad.json"
            source.write_text("{", encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-m", "bgptopofuzz", "validate", str(source)],
                cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("error:", result.stderr)


if __name__ == "__main__":
    unittest.main()
