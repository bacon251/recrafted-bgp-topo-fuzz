import ipaddress
import re
import struct

from .errors import ExperimentError
from .fuzzer import parse_ipv4_nlri, parse_malformed_update


RFC_7607 = "https://www.rfc-editor.org/rfc/rfc7607#section-2"


def path_segments(path):
    attributes = [attribute for attribute in path.get("attrs", [])
                  if attribute.get("type") == 2]
    if len(attributes) != 1:
        raise ExperimentError("AS_PATH transformation requires exactly one observed AS_PATH")
    result = []
    for segment in attributes[0].get("as_paths", []):
        kind = segment.get("segment_type")
        asns = segment.get("asns")
        if kind not in (1, 2, 3, 4) or not isinstance(asns, list) or \
                segment.get("num") != len(asns) or any(type(asn) is not int for asn in asns):
            raise ExperimentError("AS_PATH transformation requires complete segment evidence")
        result.append({"type": kind, "asns": list(asns)})
    return result


def prepend_segments(segments, asn, repeat):
    if type(asn) is not int or not 0 <= asn <= 4294967295 or \
            type(repeat) is not int or not 1 <= repeat <= 255:
        raise ExperimentError("AS-path prepend parameters are invalid")
    result = [{"type": segment["type"], "asns": list(segment["asns"])}
              for segment in segments]
    if not result or result[0]["type"] != 2:
        result.insert(0, {"type": 2, "asns": []})
    available = 255 - len(result[0]["asns"])
    result[0]["asns"] = [asn] * min(repeat, available) + result[0]["asns"]
    remaining = repeat - min(repeat, available)
    while remaining:
        count = min(remaining, 255)
        result.insert(0, {"type": 2, "asns": [asn] * count})
        remaining -= count
    return result


def effective_import_action(evidence, node_id, path):
    assignment = evidence["queries"]["import_assignment"]["data"]
    assigned = assignment.get("policies", [])
    if len(assigned) != 1 or not isinstance(assigned[0].get("name"), str):
        raise ExperimentError("AS_PATH transformation requires one effective import policy")
    definitions = [item for item in evidence["queries"]["definitions"]["data"]
                   if item.get("name") == assigned[0]["name"]]
    if len(definitions) != 1:
        raise ExperimentError("AS_PATH transformation policy definition is ambiguous")
    prefix_sets = {}
    for item in evidence["queries"]["prefix_sets"]["data"]:
        name = item.get("name")
        if not isinstance(name, str) or name in prefix_sets:
            raise ExperimentError("AS_PATH transformation prefix sets are ambiguous")
        prefix_sets[name] = item.get("prefixes")
    prefix = path.get("nlri", {}).get("prefix")
    network = ipaddress.ip_network(prefix)
    for statement in definitions[0].get("statements", []):
        conditions = statement.get("conditions", {})
        if set(conditions) - {"prefix_set"}:
            raise ExperimentError("unsupported condition in AS_PATH transformation policy")
        matched = True
        if conditions:
            condition = conditions["prefix_set"]
            if condition.get("type") != 1:
                raise ExperimentError("only ANY prefix matching supports AS_PATH transformation")
            entries = prefix_sets.get(condition.get("name"))
            if not isinstance(entries, list):
                raise ExperimentError("AS_PATH transformation prefix set is not readable")
            matched = False
            for entry in entries:
                candidate = ipaddress.ip_network(entry["ip_prefix"])
                if entry.get("mask_length_min") != candidate.prefixlen or \
                        entry.get("mask_length_max") != candidate.prefixlen:
                    raise ExperimentError("AS_PATH transformation only supports exact prefix entries")
                if candidate == network:
                    matched = True
        if not matched:
            continue
        action = statement.get("actions", {})
        if action.get("route_action") not in (1, 2):
            raise ExperimentError("AS_PATH transformation lacks a route disposition")
        if action.get("route_action") == 2:
            return False, None, statement
        prepend = action.get("as_prepend")
        if prepend is None:
            return True, path_segments(path), statement
        if set(action) - {"route_action", "as_prepend", "ext_community"}:
            raise ExperimentError("unsupported actions in import transformation policy")
        if prepend is None:
            return True, None, statement
        if prepend.get("use_left_most", False) is not False:
            raise ExperimentError("last-as is outside this AS_PATH transformation model")
        expected = None if "asn" not in prepend else prepend_segments(
            path_segments(path), prepend["asn"], prepend.get("repeat"))
        return True, expected, statement
    if assignment.get("default_action") == 1:
        return True, path_segments(path), None
    if assignment.get("default_action") == 2:
        return False, None, None
    raise ExperimentError("AS_PATH transformation has no default disposition")


def wire_extended_communities(messages, prefix):
    paths = []
    for message in messages:
        decoded = parse_malformed_update(message)
        if not decoded["complete"] or decoded["errors"]:
            raise ExperimentError("EC transformation requires a complete input UPDATE")
        if prefix in parse_ipv4_nlri(bytes.fromhex(decoded["withdrawn_hex"])):
            raise ExperimentError("EC input contains an intervening withdrawal")
        if prefix not in parse_ipv4_nlri(bytes.fromhex(decoded["nlri_hex"])):
            continue
        attrs = [item for item in decoded["attributes"] if item["type"] == 16]
        if len(attrs) != 1:
            raise ExperimentError("EC transformation requires exactly one input EC attribute")
        data = bytes.fromhex(attrs[0]["value"])
        if not data or len(data) % 8:
            raise ExperimentError("EC input is empty or has a non-integral length")
        paths.append([data[index:index + 8].hex() for index in range(0, len(data), 8)])
    if len(paths) != 1:
        raise ExperimentError("expected exactly one attributable input EC UPDATE")
    return paths[0]


def api_extended_communities(path):
    attrs = path.get("attrs")
    if not isinstance(attrs, list):
        raise ExperimentError("EC path attribute view is missing")
    attrs = [item for item in attrs if item.get("type") == 16]
    if not attrs:
        return []
    if len(attrs) != 1 or not isinstance(attrs[0].get("value"), list):
        raise ExperimentError("EC path attribute is ambiguous")
    result = []
    for community in attrs[0]["value"]:
        kind, subtype = community.get("type"), community.get("subtype")
        if type(kind) is not int or type(subtype) is not int or not 0 <= subtype <= 255:
            raise ExperimentError("EC type or subtype is not observable")
        if kind in (0, 64) and "value" in community:
            match = re.fullmatch(r"([0-9]+):([0-9]+)", community["value"])
            if match is None or int(match[1]) > 65535 or int(match[2]) > 4294967295:
                raise ExperimentError("EC two-octet value is not observable")
            data = bytes([kind, subtype]) + int(match[1]).to_bytes(2, "big") + \
                int(match[2]).to_bytes(4, "big")
        elif kind in (0, 64) and subtype == 4 and \
                type(community.get("asn")) is int and type(community.get("bandwidth")) in (int, float):
            data = bytes([kind, subtype]) + struct.pack(">Hf", community["asn"],
                                                         community["bandwidth"])
        else:
            raise ExperimentError("unsupported EC representation in observer")
        result.append(data.hex())
    return result


def remove_extended_communities(values, readback):
    if readback.get("type") != 2 or not isinstance(readback.get("communities"), list):
        raise ExperimentError("effective EC action is not a readable REMOVE")
    result = []
    for value in values:
        data = bytes.fromhex(value)
        kind, subtype = data[0], data[1]
        if kind not in (0, 64) or subtype not in (2, 3):
            raise ExperimentError("only two-octet AS-specific RT/SoO input is supported")
        text = str(int.from_bytes(data[2:4], "big")) + ":" + \
            str(int.from_bytes(data[4:8], "big"))
        removed = False
        for expression in readback["communities"]:
            match = re.fullmatch(r"(?i)(rt|soo):\^?([0-9]+):([0-9]+)\$?", expression)
            if match is None:
                raise ExperimentError("EC REMOVE uses an unsupported expression")
            expected_subtype = 2 if match[1].lower() == "rt" else 3
            if subtype == expected_subtype and text == str(int(match[2])) + ":" + str(int(match[3])):
                removed = True
        if not removed:
            result.append(value)
    return result


def evaluate_extended_community_remove(evidence, node_id, after, input_messages):
    result = {"rule": "R3:POLICY_EXTENDED_COMMUNITY_REMOVAL", "node": node_id,
              "source": "effective import policy readback and actual input wire"}
    try:
        if after.get("status") != "COMPLETE" or not after.get("stable") or \
                evidence.get("status") != "COMPLETE":
            raise ExperimentError("post-policy observation or policy evidence is not stable and complete")
        if after.get("adj_in", {}).get("status") != "COMPLETE" or \
                after.get("global_rib", {}).get("status") != "COMPLETE":
            raise ExperimentError("pre-policy or accepted path observation is incomplete")
        received = after.get("adj_in", {}).get("paths", [])
        accepted = after.get("global_rib", {}).get("paths", [])
        if len(received) != 1 or len(accepted) != 1:
            raise ExperimentError("one received and one accepted path are required")
        if received[0].get("nlri") != accepted[0].get("nlri") or \
                received[0].get("peer-address") != accepted[0].get("peer-address") or \
                after["adj_in"].get("peer") != received[0].get("peer-address"):
            raise ExperimentError("received and accepted path identities differ")
        prefix = received[0].get("nlri", {}).get("prefix")
        permitted, _, statement = effective_import_action(evidence, node_id, received[0])
        if not permitted:
            return dict(result, verdict="NOT_APPLICABLE", reason="effective import policy rejects the path")
        if statement is None or "ext_community" not in statement.get("actions", {}):
            return dict(result, verdict="NOT_APPLICABLE", reason="no EC remove action matched")
        input_values = wire_extended_communities(input_messages, prefix)
        received_values = api_extended_communities(received[0])
        if sorted(input_values) != sorted(received_values):
            raise ExperimentError("pre-policy EC values differ from actual wire")
        expected = remove_extended_communities(input_values, statement["actions"]["ext_community"])
        actual = api_extended_communities(accepted[0])
        result.update(prefix=prefix, statement=statement["name"], input=input_values,
                      expected=sorted(expected), actual=sorted(actual))
        if sorted(expected) != sorted(actual):
            return dict(result, verdict="CONSTRAINT_VIOLATION", code="ATTRIBUTE_VALUE_MISMATCH")
    except (ExperimentError, KeyError, TypeError, ValueError) as error:
        return dict(result, verdict="INCOMPLETE", reason=str(error))
    return dict(result, verdict="NO_VIOLATION")


def wire_segments(messages, prefix):
    paths = []
    for message in messages:
        decoded = parse_malformed_update(message)
        if not decoded["complete"] or decoded["errors"]:
            raise ExperimentError("AS_PATH export evidence requires a complete announcement")
        if prefix in parse_ipv4_nlri(bytes.fromhex(decoded["withdrawn_hex"])):
            raise ExperimentError("target path has an intervening withdrawal")
        if prefix not in parse_ipv4_nlri(bytes.fromhex(decoded["nlri_hex"])):
            continue
        attributes = [item for item in decoded["attributes"] if item["type"] == 2]
        if len(attributes) != 1:
            raise ExperimentError("export UPDATE must have exactly one AS_PATH")
        data = bytes.fromhex(attributes[0]["value"])
        segments = []
        offset = 0
        while offset < len(data):
            if offset + 2 > len(data):
                raise ExperimentError("export AS_PATH has a truncated segment header")
            kind, count = data[offset], data[offset + 1]
            if kind not in (1, 2, 3, 4) or count == 0 or offset + 2 + 4 * count > len(data):
                raise ExperimentError("export AS_PATH segment is invalid")
            asns = [int.from_bytes(data[offset + 2 + index * 4:offset + 6 + index * 4], "big")
                    for index in range(count)]
            segments.append({"type": kind, "asns": asns})
            offset += 2 + 4 * count
        if offset != len(data):
            raise ExperimentError("export AS_PATH length differs from its segments")
        paths.append(segments)
    if len(paths) != 1:
        raise ExperimentError("expected exactly one attributable export UPDATE")
    return paths[0]


def evaluate_as_path_prepend(evidence, node_id, local_as, after, export_messages, session):
    result = {"rule": "R3:POLICY_AS_PATH_TRANSFORMATION", "node": node_id,
              "source": "effective policy readback", "standard": RFC_7607}
    if after.get("status") != "COMPLETE" or not after.get("stable"):
        return dict(result, verdict="INCOMPLETE", reason="post-policy observation is not stable")
    received = after.get("adj_in", {}).get("paths", [])
    accepted = after.get("global_rib", {}).get("paths", [])
    if len(received) != 1 or len(accepted) != 1:
        return dict(result, verdict="INCOMPLETE", reason="one received and one accepted path are required")
    if accepted[0].get("nlri") != received[0].get("nlri") or \
            accepted[0].get("peer-address") != received[0].get("peer-address"):
        return dict(result, verdict="INCOMPLETE", reason="received and accepted path identities differ")
    try:
        permitted, expected, statement = effective_import_action(evidence, node_id, received[0])
        if not permitted:
            return dict(result, verdict="NOT_APPLICABLE", reason="effective import policy rejects the path")
        if statement is None or "as_prepend" not in statement.get("actions", {}):
            return dict(result, verdict="NOT_APPLICABLE", reason="no prepend action matched the path")
        actual = path_segments(accepted[0])
        input_segments = path_segments(received[0])
        if any(asn == 0 for segment in input_segments for asn in segment["asns"]):
            return dict(result, verdict="INCOMPLETE", reason="AS0 input requires the malformed-input rule")
        result.update(prefix=received[0]["nlri"]["prefix"], statement=statement["name"],
                      expected_import=expected, actual_import=actual,
                      policy_checks=[{"attribute": "AS_PATH", "stage": "import",
                                      "verdict": "INCOMPLETE" if expected is None else "COMPLETE"}])
        if expected is not None and actual != expected:
            return dict(result, verdict="CONSTRAINT_VIOLATION",
                        code="ATTRIBUTE_VALUE_MISMATCH", stage="import")
        export = after.get("export")
        if not export or export.get("status") != "COMPLETE" or \
                not export.get("neighbor", {}).get("established"):
            return dict(result, verdict="INCOMPLETE", reason="export session or observation is incomplete")
        dut_side = "left" if session["left"] == node_id else "right"
        other_side = "right" if dut_side == "left" else "left"
        neighbor = export["neighbor"].get("neighbor", {})
        remote_as = session[other_side + "_endpoint"]["as"]
        local_caps = neighbor.get("state", {}).get("local_cap", [])
        remote_caps = neighbor.get("state", {}).get("remote_cap", [])
        four_octet = [capability.get("Cap", {}).get("FourOctetAsn", {}).get("asn")
                      for capability in local_caps + remote_caps
                      if "FourOctetAsn" in capability.get("Cap", {})]
        if neighbor.get("conf", {}).get("local_asn") != remote_as or \
                neighbor.get("conf", {}).get("peer_asn") != local_as or \
                sorted(four_octet) != sorted([local_as, remote_as]) or \
                neighbor.get("state", {}).get("router_id") != \
                session[dut_side + "_endpoint"]["router_id"]:
            return dict(result, verdict="INCOMPLETE",
                        reason="export peer identity or four-octet AS capability differs")
        adj_out_evidence = export.get("adj_out", {})
        adj_out = adj_out_evidence.get("paths", [])
        if adj_out_evidence.get("status") == "COMPLETE" and adj_out:
            if len(adj_out) != 1 or adj_out[0].get("nlri") != accepted[0].get("nlri"):
                return dict(result, verdict="INCOMPLETE", reason="Adj-Out path is ambiguous")
            actual_adj_out = path_segments(adj_out[0])
        else:
            actual_adj_out = None
        expected_export = prepend_segments(actual, local_as, 1)
        actual_wire = wire_segments(export_messages, result["prefix"])
        result.update(expected_export=expected_export, actual_adj_out=actual_adj_out,
                      adj_out_status=adj_out_evidence.get("status", "UNOBSERVED"),
                      actual_export=actual_wire)
        if (actual_adj_out is not None and actual_adj_out != expected_export) or \
                actual_wire != expected_export:
            return dict(result, verdict="CONSTRAINT_VIOLATION",
                        code="ATTRIBUTE_VALUE_MISMATCH", stage="export")
        if any(asn == 0 for stage in (actual, actual_wire)
               for segment in stage for asn in segment["asns"]):
            return dict(result, verdict="CONSTRAINT_VIOLATION",
                        code="RESERVED_AS_IN_AS_PATH", stage="origination-or-propagation")
        downstream = export.get("downstream_rib")
        if not downstream or downstream.get("status") != "COMPLETE" or \
                not downstream.get("route_present"):
            return dict(result, verdict="INCOMPLETE", reason="downstream accepted path is not confirmed")
        downstream_paths = downstream.get("paths", [])
        if len(downstream_paths) != 1 or downstream_paths[0].get("nlri") != accepted[0].get("nlri") or \
                path_segments(downstream_paths[0]) != actual_wire:
            return dict(result, verdict="INCOMPLETE", reason="downstream path identity or AS_PATH is ambiguous")
    except (ExperimentError, KeyError, TypeError, ValueError) as error:
        return dict(result, verdict="INCOMPLETE", reason=str(error))
    return dict(result, verdict="NO_VIOLATION")


def frr_prepend_rule(constraints, materialized, binding, after, export_messages, probe_id):
    from .oracle import evaluate_assignment

    result = {"rule": "R3/R5:FRR_AS_PATH_PREPEND", "standard": RFC_7607,
              "source": "daemon-effective route-map setClauses"}
    if constraints.get("experiment_sha256") != materialized.get("experiment_sha256") or \
            after.get("experiment_sha256") != materialized.get("experiment_sha256") or \
            after.get("collection", {}).get("wire", {}).get("update_confirmed") is not True:
        return dict(result, status="INCOMPLETE", reason="FRR experiment identity or input wire differs")
    if after.get("collection", {}).get("status") != "COMPLETE" or \
            after.get("collection", {}).get("stable") is not True:
        return dict(result, status="INCOMPLETE", reason="FRR observation is not complete and stable")
    try:
        seed = next(item for item in binding["seeds"] if item["id"] == probe_id)
        prefix = seed["prefix"]
        dut = materialized["injection"]["dut"]
        source = binding["transport"]["source_ip"]
        received_table = after["nodes"][dut]["adj_in"][source]
        received = received_table.get(prefix, [])
        accepted = after["nodes"][dut]["rib"].get(prefix, [])
        if len(received) != 1 or received[0].get("peer") != source or \
                any(asn == 0 for segment in received[0].get("as_path", [])
                    for asn in segment.get("asns", [])):
            raise ExperimentError("FRR prepend requires one legal, attributable input path")
        configured = constraints["nodes"][dut]["peers"][source]
        decision = evaluate_assignment(configured["import"], received[0])
        if not decision["allowed"]:
            return dict(result, status="NOT_APPLICABLE", reason="effective import policy rejects the path")
        expected = received[0]["as_path"]
        prepend = None
        for clause in decision["set_clauses"]:
            if clause.startswith("metric "):
                continue
            if not clause.startswith("as-path prepend "):
                raise ExperimentError("unsupported FRR attribute action: " + clause)
            asns_text = clause.removeprefix("as-path prepend ").split()
            if not asns_text or any(not token.isdigit() for token in asns_text):
                raise ExperimentError("FRR prepend readback is not numeric")
            asns = [int(token) for token in asns_text]
            if len(asns) > 255 or len(set(asns)) != 1:
                raise ExperimentError("FRR prepend expects one AS repeated at most 255 times")
            prepend = {"asn": asns[0], "repeat": len(asns),
                       "statement": decision["statement"], "clause": clause}
            expected = prepend_segments(expected, asns[0], len(asns))
        if prepend is None:
            return None
        if len(accepted) != 1 or accepted[0].get("peer") != source:
            raise ExperimentError("FRR post-import path is missing or ambiguous")
        actual = accepted[0]["as_path"]
        result.update(prefix=prefix, statement=decision["statement"], prepend=prepend,
                      expected_import=expected, actual_import=actual)
        if actual != expected:
            return dict(result, status="CONSTRAINT_VIOLATION", code="ATTRIBUTE_VALUE_MISMATCH",
                        stage="import")
        export_candidates = [session for session in materialized["topology"]["sessions"]
                             if session["id"] != binding["session"] and
                             dut in (session["left"], session["right"])]
        if len(export_candidates) != 1:
            raise ExperimentError("FRR prepend requires one unambiguous export session")
        export_session = export_candidates[0]
        export_side = "left" if export_session["left"] == dut else "right"
        other_side = "right" if export_side == "left" else "left"
        export_peer = export_session[other_side + "_endpoint"]["ip"]
        neighbor = [item for item in after["nodes"][dut]["neighbors"]
                    if item["peer"] == export_peer]
        if len(neighbor) != 1 or neighbor[0].get("session_state") != "established" or \
                neighbor[0].get("remote_as") != export_session[other_side + "_endpoint"]["as"]:
            raise ExperimentError("FRR export session identity is not established")
        local_as = neighbor[0].get("local_as")
        expected_export = prepend_segments(actual, local_as, 1)
        adj_out = after["nodes"][dut]["adj_out"][export_peer].get(prefix, [])
        if len(adj_out) != 1:
            raise ExperimentError("FRR Adj-Out path is missing or ambiguous")
        actual_adj_out = adj_out[0]["as_path"]
        actual_wire = wire_segments(export_messages, prefix)
        result.update(expected_export=expected_export, actual_adj_out=actual_adj_out,
                      actual_export=actual_wire)
        if actual_adj_out != expected_export or actual_wire != expected_export:
            return dict(result, status="CONSTRAINT_VIOLATION", code="ATTRIBUTE_VALUE_MISMATCH",
                        stage="export")
        if any(asn == 0 for stage in (actual, actual_adj_out, actual_wire)
               for segment in stage for asn in segment["asns"]):
            return dict(result, status="CONSTRAINT_VIOLATION", code="RESERVED_AS_IN_AS_PATH",
                        stage="origination-or-propagation")
        downstream = after["nodes"][export_session[other_side]]["rib"].get(prefix, [])
        if len(downstream) != 1 or downstream[0]["as_path"] != actual_wire:
            raise ExperimentError("FRR downstream path is not confirmed")
        result["downstream_as_path"] = downstream[0]["as_path"]
    except (ExperimentError, KeyError, TypeError, ValueError, StopIteration) as error:
        return dict(result, status="INCOMPLETE", reason=str(error))
    return dict(result, status="NO_VIOLATION")
