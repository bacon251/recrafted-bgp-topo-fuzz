import argparse
import json
import sys

from .compiler import compile_path
from .errors import ExperimentError
from .jsonutil import read_json, write_json
from .model import compile_experiment


def parser():
    root = argparse.ArgumentParser(prog="bgptopofuzz")
    commands = root.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate", help="validate and canonicalize an ExperimentSpec")
    validate.add_argument("source")
    compile_ = commands.add_parser("compile", help="compile an ExperimentSpec into shared artifacts")
    compile_.add_argument("source")
    compile_.add_argument("--output", required=True)
    compile_.add_argument("--frr", action="store_true", help="also render FRR router configurations")
    compile_.add_argument("--batfish", action="store_true", help="also render a Batfish FRR snapshot")
    compile_.add_argument("--feature", help="append a reviewed feature overlay JSON")
    analyze = commands.add_parser("analyze-batfish", help="independently check a compiled Batfish snapshot")
    analyze.add_argument("compiled")
    analyze.add_argument("--output", required=True)
    analyze.add_argument("--host", default="localhost")
    analyze.add_argument("--port", type=int, default=9996)
    analyze.add_argument("--network")
    daemon = commands.add_parser("daemon-check", help="load FRR configs in an isolated rootless lab")
    daemon.add_argument("compiled")
    daemon.add_argument("--frr-root", required=True)
    daemon.add_argument("--output", required=True)
    extract = commands.add_parser("extract-constraints", help="derive constraints from daemon evidence")
    extract.add_argument("compiled")
    extract.add_argument("daemon_dir")
    extract.add_argument("--output", required=True)
    evaluate = commands.add_parser("evaluate-observation", help="evaluate one probe's route-set observations")
    evaluate.add_argument("before")
    evaluate.add_argument("after")
    evaluate.add_argument("constraints")
    evaluate.add_argument("compiled")
    evaluate.add_argument("probe")
    evaluate.add_argument("--output", required=True)
    project = commands.add_parser("project-fuzzer", help="project a FuzzerBinding into ProtocolFuzzer assets")
    project.add_argument("compiled")
    project.add_argument("--output", required=True)
    project.add_argument("--catalog")
    observe = commands.add_parser("observe-frr", help="collect a stable FRR Observation")
    observe.add_argument("compiled")
    observe.add_argument("runtime")
    observe.add_argument("phase", choices=("before", "after", "cleaned"))
    observe.add_argument("output")
    observe.add_argument("--wire-json")
    group = commands.add_parser("run-group", help="run and verify a ConfigurationGroup")
    group.add_argument("compiled")
    group.add_argument("projection")
    group.add_argument("constraints")
    group.add_argument("--frr-root", required=True)
    group.add_argument("--protofuzzer", required=True)
    group.add_argument("--output", required=True)
    group.add_argument("--replays", type=int, default=2)
    campaign = commands.add_parser("run-campaign", help="run independent ConfigurationGroups sequentially")
    campaign.add_argument("manifest")
    campaign.add_argument("--frr-root", required=True)
    campaign.add_argument("--protofuzzer", required=True)
    campaign.add_argument("--output", required=True)
    campaign.add_argument("--replays", type=int, default=2)
    return root


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        if args.command == "validate":
            artifacts = compile_experiment(read_json(args.source))
            summary = {
                "status": "VALID",
                "name": artifacts["materialized"]["name"],
                "experiment_sha256": artifacts["materialized"]["experiment_sha256"],
                "binding_sha256": artifacts["fuzzer_binding"]["binding_sha256"],
                "rules": len(artifacts["constraints"]["rules"]),
            }
        elif args.command == "compile":
            artifacts = compile_path(args.source, args.output, frr=args.frr, batfish=args.batfish,
                                     feature=args.feature)
            summary = {
                "status": "COMPILED",
                "output": args.output,
                "experiment_sha256": artifacts["materialized"]["experiment_sha256"],
                "binding_sha256": artifacts["fuzzer_binding"]["binding_sha256"],
                "seeds": len(artifacts["fuzzer_binding"]["seeds"]),
                "frr": args.frr or args.batfish,
                "batfish": args.batfish,
                "feature": args.feature,
            }
        elif args.command == "analyze-batfish":
            from .batfish import analyze_batfish
            evidence = analyze_batfish(args.compiled, args.output, host=args.host,
                                       port=args.port, network=args.network)
            summary = {"status": evidence["status"], "output": args.output,
                       "checks": len(evidence["checks"]),
                       "evidence_sha256": evidence["evidence_sha256"]}
        elif args.command == "daemon-check":
            from .frr_runtime import daemon_check
            evidence = daemon_check(args.compiled, args.frr_root, args.output)
            summary = {"status": evidence["status"], "output": args.output,
                       "checks": len(evidence["checks"]),
                       "evidence_sha256": evidence["evidence_sha256"]}
        elif args.command == "extract-constraints":
            from .constraints import extract_from_directory
            constraints = extract_from_directory(args.compiled, args.daemon_dir, args.output)
            summary = {"status": "EXTRACTED", "output": args.output,
                       "constraints_sha256": constraints["constraints_sha256"]}
        elif args.command == "evaluate-observation":
            from .oracle import evaluate_seed
            result = evaluate_seed(read_json(args.before), read_json(args.after),
                                   read_json(args.constraints),
                                   read_json(args.compiled + "/materialized.json"), args.probe)
            from .runner import enforce_seed_witnesses
            result = enforce_seed_witnesses(
                result, read_json(args.compiled + "/constraints.json"), args.probe)
            write_json(args.output, result)
            summary = {"status": result["verdict"], "output": args.output,
                       "checks": len(result["rules"]), "witnesses": result["witnesses"]}
        elif args.command == "project-fuzzer":
            from .fuzzer import project_fuzzer
            manifest = project_fuzzer(args.compiled, args.output, args.catalog)
            summary = {"status": "PROJECTED", "output": args.output,
                       "seeds": len(manifest["ordered_seeds"]),
                       "projection_sha256": manifest["projection_sha256"]}
        elif args.command == "observe-frr":
            from .frr_observer import collect_stable
            from pathlib import Path
            output = Path(args.output)
            if output.exists() and any(output.iterdir()):
                raise ExperimentError("output directory is not empty: " + str(output))
            observation = collect_stable(
                read_json(args.compiled + "/materialized.json"), Path(args.runtime), args.phase,
                output, args.phase, read_json(args.wire_json) if args.wire_json else None)
            summary = {"status": observation["collection"]["status"], "output": args.output,
                       "stable": observation["collection"]["stable"]}
        elif args.command == "run-campaign":
            from .campaign import run_campaign
            result = run_campaign(args.manifest, args.frr_root, args.protofuzzer,
                                  args.output, args.replays)
            summary = {"status": result["verdict"], "output": args.output,
                       "groups": len(result["groups"]), "replays": args.replays,
                       "campaign_sha256": result["campaign_sha256"]}
        else:
            from .runner import run_group
            result = run_group(args.compiled, args.projection, args.constraints,
                               args.frr_root, args.protofuzzer, args.output, args.replays)
            summary = {"status": result["verdict"], "output": args.output,
                       "replays": len(result["attempts"]),
                       "comparison": result["comparison"]}
        print(json.dumps(summary, sort_keys=True))
        return 0 if summary["status"] not in ("CONFIG_MISMATCH", "INCOMPLETE") else 3
    except (ExperimentError, OSError, json.JSONDecodeError) as error:
        print("error: " + str(error), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
