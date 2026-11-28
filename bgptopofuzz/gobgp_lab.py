import hashlib
import json
from pathlib import Path
import subprocess

from .errors import ExperimentError
from .frr import router_sessions, session_sides
from .jsonutil import write_json


SCRIPT = Path(__file__).resolve().parent / "assets" / "gobgp_netns.sh"


def sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def prefix_set_name(policy_id, statement_id):
    return policy_id + "__" + statement_id + "__prefix"


def as_path_set_name(policy_id, statement_id):
    return policy_id + "__" + statement_id + "__as_path"


def render_policies(materialized, node_id):
    actions = {"accept": "accept-route", "reject": "reject-route"}
    bindings = {direction: [] for direction in ("import", "export")}
    for policy in materialized["topology"]["policies"]:
        if policy["node"] == node_id:
            bindings[policy["direction"]].append(policy["id"])
    lines = [
        "", "[global.apply-policy.config]",
        'default-import-policy = "accept-route"',
        'default-export-policy = "accept-route"',
    ]
    for direction, names in bindings.items():
        if len(names) > 1:
            raise ExperimentError("GoBGP global RIB supports one %s policy per node" % direction)
        if names:
            lines.append("%s-policy-list = %s" % (direction, json.dumps(names)))
    for policy in materialized["topology"]["policies"]:
        if policy["node"] != node_id:
            continue
        if set(policy) != {"id", "node", "session", "direction", "default", "statements"}:
            raise ExperimentError("unsupported GoBGP policy structure " + policy["id"])
        for statement in policy["statements"]:
            if set(statement) - {"id", "match", "action", "set"} or \
                    set(statement["match"]) - {"prefix", "as_path"}:
                raise ExperimentError("unsupported GoBGP policy statement " + statement["id"])
        for statement in policy["statements"]:
            if "prefix" in statement["match"]:
                lines.extend([
                    "", "[[defined-sets.prefix-sets]]",
                    'prefix-set-name = "%s"' % prefix_set_name(policy["id"], statement["id"]),
                    "[[defined-sets.prefix-sets.prefix-list]]",
                    'ip-prefix = "%s"' % statement["match"]["prefix"],
                ])
        for statement in policy["statements"]:
            if "as_path" in statement["match"]:
                lines.extend([
                    "", "[[defined-sets.bgp-defined-sets.as-path-sets]]",
                    'as-path-set-name = "%s"' % as_path_set_name(policy["id"], statement["id"]),
                    'as-path-list = [%s]' % json.dumps(statement["match"]["as_path"]),
                ])
        lines.extend(["", "[[policy-definitions]]", 'name = "%s"' % policy["id"]])
        ordered = [(statement["id"], statement["match"], statement["action"],
                    statement.get("set", {})) for statement in policy["statements"]]
        ordered.append((policy["id"] + "__default", {}, policy["default"], {}))
        for statement_id, match, action, set_actions in ordered:
            if set_actions and set(set_actions) not in (
                    {"as_path_prepend"}, {"extended_community_remove"}):
                raise ExperimentError("unsupported GoBGP set action in " + statement_id)
            if action not in actions:
                raise ExperimentError("unsupported GoBGP policy action " + action)
            lines.extend(["", "[[policy-definitions.statements]]", 'name = "%s"' % statement_id])
            if "prefix" in match:
                lines.extend([
                    "[policy-definitions.statements.conditions.match-prefix-set]",
                    'prefix-set = "%s"' % prefix_set_name(policy["id"], statement_id),
                ])
            if "as_path" in match:
                lines.extend([
                    "[policy-definitions.statements.conditions.bgp-conditions.match-as-path-set]",
                    'as-path-set = "%s"' % as_path_set_name(policy["id"], statement_id),
                ])
            lines.extend([
                "[policy-definitions.statements.actions]",
                'route-disposition = "%s"' % actions[action],
            ])
            if "as_path_prepend" in set_actions:
                prepend = set_actions["as_path_prepend"]
                lines.extend([
                    "[policy-definitions.statements.actions.bgp-actions.set-as-path-prepend]",
                    'as = "%d"' % prepend["asn"],
                    'repeat-n = %d' % prepend["repeat"],
                ])
            if "extended_community_remove" in set_actions:
                removal = set_actions["extended_community_remove"]["values"]
                lines.extend([
                    "[policy-definitions.statements.actions.bgp-actions.set-ext-community]",
                    'options = "remove"',
                    "[policy-definitions.statements.actions.bgp-actions.set-ext-community.set-ext-community-method]",
                    'communities-list = %s' % json.dumps(removal),
                ])
    return lines


def render_router(materialized, node, confederation=None, idle_hold_after_reset=None):
    if node["kind"] != "router":
        raise ExperimentError("refusing to render GoBGP configuration for external speaker " + node["id"])
    if idle_hold_after_reset is not None and (
            type(idle_hold_after_reset) not in (int, float) or
            not 0 < idle_hold_after_reset <= 3600):
        raise ExperimentError("GoBGP idle-hold must be a finite positive number of seconds")
    lines = [
        "[global.config]",
        "as = %d" % node["as"],
        'router-id = "%s"' % node["router_id"],
    ]
    if confederation is not None:
        lines.extend([
            "",
            "[global.confederation.config]",
            "enabled = true",
            "identifier = %d" % confederation,
            "member-as-list = [%d]" % next(
                item["as"] for item in materialized["topology"]["nodes"]
                if item["id"] == materialized["injection"]["speaker"]),
        ])
    lines.extend(render_policies(materialized, node["id"]))
    nodes = {item["id"]: item for item in materialized["topology"]["nodes"]}
    for session in router_sessions(materialized, node["id"]):
        _, remote = session_sides(session, node["id"])
        lines.extend([
            "",
            "[[neighbors]]",
            "[neighbors.config]",
            'neighbor-address = "%s"' % remote["ip"],
            "peer-as = %d" % remote["as"],
        ])
        for family in session["address_families"]:
            if family != "ipv4-unicast":
                raise ExperimentError("unsupported GoBGP address family " + family)
            lines.extend([
                "",
                "[[neighbors.afi-safis]]",
                "[neighbors.afi-safis.config]",
                'afi-safi-name = "ipv4-unicast"',
            ])
        lines.extend([
            "",
            "[neighbors.transport.config]",
            "passive-mode = " + json.dumps(
                nodes[remote["node"]]["kind"] == "external_speaker" or node["id"] > remote["node"]),
        ])
        lines.extend(["", "[neighbors.timers.config]", "connect-retry = 1"])
        if idle_hold_after_reset is not None:
            lines.append("idle-hold-time-after-reset = %g" % idle_hold_after_reset)
    return "\n".join(lines) + "\n"


def write_plan(compiled, materialized, output, gobgp_binary, confederation=None,
               idle_hold_after_reset=None):
    if confederation is not None and (
            type(confederation) is not int or not 1 <= confederation <= 4294967295):
        raise ExperimentError("confederation must be an AS identifier in 1..4294967295")
    gobgp_binary = Path(gobgp_binary).resolve()
    if not gobgp_binary.is_file():
        raise ExperimentError("GoBGP binary does not exist: " + str(gobgp_binary))
    plan = Path(output) / "plan"
    configs = plan / "configs"
    configs.mkdir(parents=True, exist_ok=True)

    lines = []
    for node in materialized["topology"]["nodes"]:
        lines.append("node %s %s" % (node["id"], node["kind"]))
    for link in materialized["topology"]["links"]:
        first, second = link["endpoints"]
        lines.append("link %s %s %s %s %s %s" % (
            first["node"], first["interface"], first["address"],
            second["node"], second["interface"], second["address"]))
    (plan / "topo.conf").write_text("\n".join(lines) + "\n", encoding="utf-8")
    (plan / "gobgp-binary").write_text(str(gobgp_binary) + "\n", encoding="utf-8")

    config_paths = []
    for node in materialized["topology"]["nodes"]:
        if node["kind"] != "router":
            continue
        config = render_router(materialized, node, confederation,
                               idle_hold_after_reset=idle_hold_after_reset)
        path = configs / (node["id"] + "-gobgp.conf")
        path.write_text(config, encoding="utf-8")
        config_paths.append(path)

    files = {}
    for path in sorted(config_paths):
        files[path.relative_to(plan).as_posix()] = sha256_file(path)
    write_json(plan / "config-manifest.json", {
        "schema_version": "bgptopofuzz.gobgp-config-manifest/v1",
        "experiment_sha256": materialized["experiment_sha256"],
        "materialized_sha256": materialized["materialized_sha256"],
        "files": files,
    })
    return plan


def binary_metadata(gobgp_binary):
    gobgp_binary = Path(gobgp_binary).resolve()
    if not gobgp_binary.is_file():
        raise ExperimentError("GoBGP binary does not exist: " + str(gobgp_binary))
    output = subprocess.check_output(
        [str(gobgp_binary), "--version"], text=True,
        stderr=subprocess.STDOUT, timeout=15)
    lines = output.splitlines()
    if not lines or not lines[0].strip():
        raise ExperimentError("GoBGP binary returned an empty version")
    return {"version": lines[0].strip(), "sha256": sha256_file(gobgp_binary)}


def run_script(action, plan, runtime, gobgp_binary):
    if action not in ("up", "down", "_inside"):
        raise ExperimentError("unknown GoBGP runtime action: " + action)
    plan = Path(plan).resolve()
    runtime = Path(runtime).resolve()
    runtime.mkdir(parents=True, exist_ok=True)
    command = ["bash", str(SCRIPT), action, str(plan), str(runtime),
               str(Path(gobgp_binary).resolve())]
    completed = subprocess.run(
        command, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=30, check=False)
    (runtime / (action + ".stdout.txt")).write_text(
        completed.stdout + completed.stderr, encoding="utf-8")
    if completed.returncode != 0:
        raise RuntimeError("GoBGP runtime %s failed with exit %d; see %s" % (
            action, completed.returncode, runtime / "topo_up.log"))
    return completed
