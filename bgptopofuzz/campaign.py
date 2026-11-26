from pathlib import Path

from .compiler import validate_config_manifest
from .errors import ExperimentError
from .frr_observer import OBSERVER_PROFILE
from .jsonutil import read_json, semantic_sha256, write_json
from .model import identifier, object_fields, require
from .runner import PATCH_FILE, binary_metadata, run_group, sha256_file

SCHEMA = "bgptopofuzz.campaign/v1"
RESULT_SCHEMA = "bgptopofuzz.campaign-result/v1"


def group_fingerprint(materialized, binding, projection, constraints, config_manifest,
                      runtime_stack=None):
    return semantic_sha256({
        "materialized_sha256": materialized["materialized_sha256"],
        "binding_sha256": binding["binding_sha256"],
        "projection_sha256": projection["projection_sha256"],
        "configuration_files": config_manifest["files"],
        "stack": runtime_stack or {
            "stack": config_manifest["stack"],
            "version": "bgpd version " + config_manifest["target_version"],
        },
        "open": binding["open"],
        "observer": OBSERVER_PROFILE,
        "constraints": {
            "schema_version": constraints["schema_version"],
            "experiment_sha256": constraints["experiment_sha256"],
            "materialized_sha256": constraints["materialized_sha256"],
            "address_nodes": constraints["address_nodes"],
            "nodes": constraints["nodes"],
        },
    })


def preflight_group(raw, context, runtime_stack=None):
    object_fields(raw, {"id", "compiled", "projection", "constraints"}, context,
                  {"id", "compiled", "projection", "constraints"})
    group_id = identifier(raw["id"], context + ".id")
    for key in ("compiled", "projection", "constraints"):
        require(isinstance(raw[key], str) and raw[key], context + "." + key + " must be a path")
    compiled = Path(raw["compiled"]).resolve()
    projection_path = Path(raw["projection"]).resolve()
    constraints_path = Path(raw["constraints"]).resolve()
    materialized = read_json(compiled / "materialized.json")
    binding = read_json(compiled / "fuzzer-binding.json")
    config_manifest = validate_config_manifest(compiled, materialized)
    projection = read_json(projection_path / "manifest.json")
    constraints = read_json(constraints_path)
    if projection["binding_sha256"] != binding["binding_sha256"]:
        raise ExperimentError(context + " projection and FuzzerBinding hashes differ")
    if constraints["experiment_sha256"] != materialized["experiment_sha256"] \
            or constraints["materialized_sha256"] != materialized["materialized_sha256"]:
        raise ExperimentError(context + " runtime constraints and materialized experiment hashes differ")
    projected_seeds = [seed["probe"] for seed in projection["ordered_seeds"]]
    bound_seeds = [seed["id"] for seed in binding["seeds"]]
    if projected_seeds != bound_seeds:
        raise ExperimentError(context + " projection and binding seed order differs")
    if runtime_stack is not None \
            and runtime_stack["version"] != "bgpd version " + config_manifest["target_version"]:
        raise ExperimentError("FRR runtime version differs from compiled target for %s: %s" % (
            group_id, runtime_stack["version"]))
    fingerprint = group_fingerprint(
        materialized, binding, projection, constraints, config_manifest, runtime_stack)
    return {
        "id": group_id,
        "compiled": str(compiled),
        "projection": str(projection_path),
        "constraints": str(constraints_path),
        "experiment_sha256": materialized["experiment_sha256"],
        "materialized_sha256": materialized["materialized_sha256"],
        "fingerprint_sha256": fingerprint,
        "stack": config_manifest["stack"],
        "target_version": config_manifest["target_version"],
        "open": binding["open"],
        "observer": OBSERVER_PROFILE,
        "seeds": bound_seeds,
    }


def load_campaign(manifest_path, runtime_stack=None):
    raw = read_json(manifest_path)
    object_fields(raw, {"schema_version", "name", "groups"}, "campaign",
                  {"schema_version", "name", "groups"})
    require(raw["schema_version"] == SCHEMA, "campaign.schema_version must be " + SCHEMA)
    name = identifier(raw["name"], "campaign.name")
    require(isinstance(raw["groups"], list) and raw["groups"],
            "campaign.groups must be a non-empty ordered list")
    groups = []
    identifiers = set()
    fingerprints = {}
    for index, raw_group in enumerate(raw["groups"]):
        group = preflight_group(raw_group, "campaign.groups[%d]" % index, runtime_stack)
        require(group["id"] not in identifiers, "duplicate campaign group id: " + group["id"])
        identifiers.add(group["id"])
        fingerprint = group["fingerprint_sha256"]
        if fingerprint in fingerprints:
            raise ExperimentError("duplicate ConfigurationGroup %s and %s" % (
                fingerprints[fingerprint], group["id"]))
        fingerprints[fingerprint] = group["id"]
        groups.append(group)
    return name, groups


def run_campaign(manifest_path, frr_root, protofuzzer, output, replays=2, group_runner=None):
    manifest_path = Path(manifest_path).resolve()
    frr_root = Path(frr_root).resolve()
    protofuzzer = Path(protofuzzer).resolve()
    output = Path(output).resolve()
    require(type(replays) is int and replays >= 1, "replays must be at least one")
    if output.exists() and any(output.iterdir()):
        raise ExperimentError("output directory is not empty: " + str(output))
    stack = binary_metadata(frr_root)
    name, groups = load_campaign(manifest_path, stack)
    preflight = {
        "schema_version": "bgptopofuzz.campaign-preflight/v1",
        "name": name,
        "manifest": str(manifest_path),
        "manifest_sha256": sha256_file(manifest_path),
        "stack": stack,
        "protocol_fuzzer_sha256": sha256_file(protofuzzer),
        "rootless_patch_sha256": sha256_file(PATCH_FILE),
        "replays": replays,
        "groups": groups,
    }
    preflight["preflight_sha256"] = semantic_sha256(preflight)
    output.mkdir(parents=True, exist_ok=False)
    write_json(output / "campaign-preflight.json", preflight)
    runner = group_runner or run_group
    results = []
    for group in groups:
        group_output = output / "groups" / group["id"]
        try:
            result = runner(group["compiled"], group["projection"], group["constraints"],
                            frr_root, protofuzzer, group_output, replays)
            record = {
                "id": group["id"],
                "fingerprint_sha256": group["fingerprint_sha256"],
                "output": str(group_output),
                "verdict": result["verdict"],
                "attempts": result.get("attempts", []),
                "comparison": result.get("comparison"),
                "errors": [],
            }
        except Exception as error:
            record = {
                "id": group["id"],
                "fingerprint_sha256": group["fingerprint_sha256"],
                "output": str(group_output),
                "verdict": "INCOMPLETE",
                "attempts": [],
                "comparison": None,
                "errors": [str(error)],
            }
        results.append(record)
        write_json(output / "campaign-progress.json", {
            "schema_version": "bgptopofuzz.campaign-progress/v1",
            "name": name,
            "completed": results,
            "pending": [item["id"] for item in groups[len(results):]],
        })
    verdicts = {record["verdict"] for record in results}
    if "CONSTRAINT_VIOLATION" in verdicts:
        verdict = "CONSTRAINT_VIOLATION"
    elif "INCOMPLETE" in verdicts or len(results) != len(groups):
        verdict = "INCOMPLETE"
    elif verdicts != {"NO_VIOLATION"}:
        verdict = "INCOMPLETE"
    else:
        verdict = "NO_VIOLATION"
    summary = {
        "schema_version": RESULT_SCHEMA,
        "name": name,
        "verdict": verdict,
        "preflight_sha256": preflight["preflight_sha256"],
        "replays": replays,
        "groups": results,
        "execution": "sequential-independent-runtimes",
        "feedback_enabled": False,
    }
    summary["campaign_sha256"] = semantic_sha256(summary)
    write_json(output / "campaign-result.json", summary)
    return summary
