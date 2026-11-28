import hashlib
from pathlib import Path

from .errors import ExperimentError
from .frr import FRR_VERSION, render_batfish, render_frr
from .jsonutil import read_json, write_json
from .model import compile_experiment, require


ARTIFACTS = {
    "materialized": "materialized.json",
    "constraints": "constraints.json",
    "fuzzer_binding": "fuzzer-binding.json",
}


def compile_path(source, output, *, frr=False, batfish=False, feature=None,
                 frr_version=FRR_VERSION):
    source = Path(source)
    output = Path(output)
    if not isinstance(frr_version, str) or not frr_version.strip():
        raise ExperimentError("FRR target version must be a nonempty string")
    if not (frr or batfish) and frr_version != FRR_VERSION:
        raise ExperimentError("FRR target version requires --frr or --batfish")
    if output.exists() and any(output.iterdir()):
        raise ExperimentError("output directory is not empty: " + str(output))
    raw = read_json(source)
    if feature is not None:
        from .features import merge_feature_overlay
        raw = merge_feature_overlay(raw, read_json(feature))
    artifacts = compile_experiment(raw)
    for key, filename in ARTIFACTS.items():
        write_json(output / filename, artifacts[key])
    files = {}
    bindings = []
    if frr or batfish:
        files, bindings = render_frr(artifacts["materialized"])
        if batfish:
            files.update(render_batfish(artifacts["materialized"], files))
            from .frr import layer1_edges
            write_json(output / "batfish" / "snapshot" / "layer1_topology.json",
                       layer1_edges(artifacts["materialized"]))
    for filename, content in files.items():
        path = output / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    if files:
        write_json(output / "config-manifest.json", {
            "schema_version": "bgptopofuzz.config-manifest/v1",
            "experiment_sha256": artifacts["materialized"]["experiment_sha256"],
            "materialized_sha256": artifacts["materialized"]["materialized_sha256"],
            "stack": "frr",
            "target_version": frr_version,
            "runtime_effective_evidence": False,
            "policy_bindings": bindings,
            "files": {filename: hashlib.sha256(content.encode("utf-8")).hexdigest()
                      for filename, content in sorted(files.items())},
        })
    return artifacts


def validate_config_manifest(compiled, materialized):
    compiled = Path(compiled).resolve()
    manifest_path = compiled / "config-manifest.json"
    require(manifest_path.is_file(),
            "compiled experiment has no config manifest; compile with --frr")
    manifest = read_json(manifest_path)
    require(manifest.get("experiment_sha256") == materialized["experiment_sha256"]
            and manifest.get("materialized_sha256") == materialized["materialized_sha256"],
            "config manifest and materialized experiment hashes differ")
    require(manifest.get("stack") == "frr" and isinstance(manifest.get("target_version"), str),
            "config manifest has no FRR target version")
    files = manifest.get("files")
    require(isinstance(files, dict) and files, "config manifest has no configuration files")
    for filename, expected in sorted(files.items()):
        require(isinstance(filename, str) and isinstance(expected, str),
                "config manifest contains an invalid file hash entry")
        path = (compiled / filename).resolve()
        try:
            path.relative_to(compiled)
        except ValueError as error:
            raise ExperimentError("config manifest path escapes the compiled directory: " + filename) from error
        require(path.is_file(), "compiled configuration file is missing: " + filename)
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        require(actual == expected, "config file hash differs: " + filename)
    return manifest
