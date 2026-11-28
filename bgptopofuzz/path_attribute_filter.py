import ipaddress

from .as4_disposition import as_path_numbers
from .errors import ExperimentError
from .fuzzer import parse_ipv4_nlri
from .oracle import check_common, evaluate_assignment


def path_attribute_withdraw_rule(materialized, binding, before, after, wire, pcap, probe, constraints):
    result = {"rule": "R1/R7:PATH_ATTRIBUTE_TREAT_AS_WITHDRAW", "probe": probe["id"],
              "source": "effective neighbor path-attribute treat-as-withdraw configuration"}
    try:
        features = [feature for feature in materialized["features"]
                    if feature["type"] == "path_attribute_withdraw" and
                    feature["session"] == binding["session"] and
                    any(item["id"] == probe["id"] for item in feature["probes"])]
        if not features:
            return dict(result, status="NOT_APPLICABLE")
        if len(features) != 1 or pcap.get("update_confirmed") is not True:
            raise ExperimentError("path-attribute feature or wire evidence is incomplete")
        feature = features[0]
        attrs = pcap.get("update", {}).get("attributes")
        expected_attrs = wire["packets"][2]["update"].get("attributes")
        if not isinstance(attrs, list) or attrs != expected_attrs:
            raise ExperimentError("actual wire path attributes differ from the projection")
        if parse_ipv4_nlri(bytes.fromhex(wire["packets"][2]["update"]["nlri_hex"])) != [probe["prefix"]]:
            raise ExperimentError("wire NLRI differs from the selected probe")
        matched = [attr for attr in attrs if attr.get("type") in feature["attributes"]]
        if not matched:
            return dict(result, status="NOT_APPLICABLE", reason="configured attribute is absent")
        if len(matched) != len({attr["type"] for attr in matched}):
            raise ExperimentError("duplicate targeted attributes are outside this rule")
        source = binding["transport"]["source_ip"]
        if check_common(before, materialized, probe, False) or check_common(after, materialized, probe, True):
            raise ExperimentError("common observation prerequisites are not satisfied")
        original = [attr for attr in attrs if attr.get("type") == 2]
        nexthop = [attr for attr in attrs if attr.get("type") == 3]
        if len(original) != 1 or len(nexthop) != 1 or len(bytes.fromhex(nexthop[0]["value"])) != 4:
            raise ExperimentError("target UPDATE lacks a unique AS_PATH or valid NEXT_HOP")
        width = 4 if any(item.get("code") == 65 for item in binding["open"]["capabilities"]) else 2
        wire_nexthop = str(ipaddress.IPv4Address(bytes.fromhex(nexthop[0]["value"])))
        input_route = {"prefix": probe["prefix"], "peer": source, "valid": True,
                       "next_hops": [wire_nexthop], "as_path": [{"type": 2, "asns": as_path_numbers(
                           bytes.fromhex(original[0]["value"]), width)}], "origin": "IGP"}
        med = [attr for attr in attrs if attr.get("type") == 4]
        if med:
            if len(med) != 1 or len(bytes.fromhex(med[0]["value"])) != 4:
                raise ExperimentError("input MED is not unique or well-formed")
            input_route["med"] = int.from_bytes(bytes.fromhex(med[0]["value"]), "big")
        expected_import = evaluate_assignment(
            constraints["nodes"][binding["dut"]["node"]]["peers"][source]["import"], input_route)
        if expected_import["allowed"] is not True:
            return dict(result, status="NOT_APPLICABLE",
                        reason="independent import policy already rejects this input")
        if expected_import["set_clauses"]:
            raise ExperimentError("additional import transformations need a separate policy contract")
        for snapshot in (before, after):
            if any(snapshot["nodes"][binding["dut"]["node"]].get("view_status", {}).get(view) != "OBSERVED"
                   for view in ("rib", "adj_in", "neighbors")):
                raise ExperimentError("required RIB, Adj-In or session view is unobserved")
        if before["collection"]["observed_at"] > after["collection"]["observed_at"]:
            raise ExperimentError("path-attribute observation timestamps are reversed")
        update_frame = pcap["update"].get("frame")
        update_times = [row["frame.time_epoch"] for row in pcap["rows"]
                        if row["frame.number"] == update_frame]
        if len(update_times) != 1 or not before["collection"]["observed_at"] <= \
                float(update_times[0]) <= after["nodes"][binding["dut"]["node"]].get(
                    "rib_observed_at", -1):
            raise ExperimentError("input UPDATE is not inside the completed observation interval")
        config = after["nodes"][binding["dut"]["node"]].get("path_attribute_config", {}).get(source)
        before_config = before["nodes"][binding["dut"]["node"]].get("path_attribute_config", {}).get(source)
        if config != before_config:
            raise ExperimentError("path-attribute configuration changed during the observation")
        if sorted(config or []) != sorted(feature["attributes"]):
            raise ExperimentError("effective path-attribute configuration is missing or differs")
        for snapshot in (before, after):
            if snapshot["collection"]["status"] != "COMPLETE" or not snapshot["collection"]["stable"]:
                raise ExperimentError("path-attribute RIB observation is incomplete")
        baseline = before["nodes"][binding["dut"]["node"]]
        if probe["prefix"] in baseline.get("rib", {}) or probe["prefix"] in \
                baseline.get("adj_in", {}).get(source, {}):
            raise ExperimentError("baseline already contains the target prefix")
        baseline_neighbors = [neighbor for neighbor in baseline["neighbors"]
                              if neighbor.get("peer") == source]
        if len(baseline_neighbors) != 1 or baseline_neighbors[0].get("remote_as") != \
                binding["speaker"]["as"] or baseline_neighbors[0].get("local_as") != binding["dut"]["as"]:
            raise ExperimentError("baseline peer identity differs from the binding")
        node = after["nodes"][binding["dut"]["node"]]
        neighbors = [neighbor for neighbor in node["neighbors"] if neighbor.get("peer") == source]
        if len(neighbors) != 1 or neighbors[0].get("session_state") != "established":
            raise ExperimentError("path-attribute input session is not Established")
        received = node["adj_in"].get(source, {}).get(probe["prefix"], [])
        if len(received) > 1 or (received and (
                received[0].get("peer") != source or received[0].get("valid") is not True or
                received[0].get("as_path") != input_route["as_path"] or
                received[0].get("next_hops") != input_route["next_hops"])):
            raise ExperimentError("pre-policy input path is missing its expected identity")
        accepted = node["rib"].get(probe["prefix"], [])
        result.update(attributes=sorted(feature["attributes"]), prefix=probe["prefix"],
                      expected_accepted=False, actual_accepted=bool(accepted),
                      effective_config=config, import_policy_decision=expected_import)
        if accepted:
            if len(accepted) != 1 or accepted[0].get("peer") != source or \
                    accepted[0].get("valid") is not True or accepted[0].get("best") is not True or \
                    accepted[0].get("as_path") != input_route["as_path"] or \
                    accepted[0].get("next_hops") != input_route["next_hops"]:
                raise ExperimentError("accepted path identity is ambiguous")
            return dict(result, status="CONSTRAINT_VIOLATION", code="PATH_ATTRIBUTE_WITHDRAW_BYPASSED")
    except (ExperimentError, KeyError, TypeError, ValueError) as error:
        return dict(result, status="INCOMPLETE", reason=str(error))
    return dict(result, status="NO_VIOLATION")
