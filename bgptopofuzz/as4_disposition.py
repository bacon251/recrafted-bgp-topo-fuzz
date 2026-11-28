from .errors import ExperimentError



def as_path_numbers(value, width):
    if width not in (2, 4) or len(value) < 2:
        raise ExperimentError("AS path has an invalid encoding width or header")
    kind, count = value[0], value[1]
    if kind != 2 or count == 0 or len(value) != 2 + width * count:
        raise ExperimentError("only nonempty, well-formed AS_SEQUENCE input is supported")
    return [int.from_bytes(value[2 + index * width:2 + (index + 1) * width], "big")
            for index in range(count)]


def as4_path_disposition(binding, wire, pcap, after, probe, before):
    result = {"rule": "R4:AS4_PATH_ATTRIBUTE_DISCARD", "probe": probe,
              "source": "RFC7607 section 2; RFC6793 section 6"}
    try:
        if after["collection"]["status"] != "COMPLETE" or not after["collection"]["stable"] or \
                after["collection"]["wire"].get("update_confirmed") is not True or \
                pcap.get("update_confirmed") is not True:
            raise ExperimentError("AS4 input or RIB observation is incomplete")
        update = wire["packets"][2]["update"]
        attrs = update.get("attributes")
        if not isinstance(attrs, list) or any(type(item.get("type")) is not int for item in attrs):
            raise ExperimentError("AS4 input attribute view is missing")
        as4 = [item for item in attrs if item["type"] == 17]
        if not as4:
            return dict(result, status="NOT_APPLICABLE", reason="no AS4_PATH input")
        if len(as4) != 1 or as4[0].get("flags") != 192:
            raise ExperimentError("AS4_PATH flags or multiplicity are outside this rule")
        as_path = [item for item in attrs if item["type"] == 2]
        if len(as_path) != 1:
            raise ExperimentError("AS4_PATH disposition requires exactly one original AS_PATH")
        four_octet = any(item.get("code") == 65 for item in binding["open"]["capabilities"])
        original = as_path_numbers(bytes.fromhex(as_path[0]["value"]), 4 if four_octet else 2)
        if 0 in original:
            return dict(result, status="NOT_APPLICABLE",
                        reason="AS0 in the original AS_PATH requires its own withdrawal rule")
        extra = as_path_numbers(bytes.fromhex(as4[0]["value"]), 4)
        if 0 not in extra:
            return dict(result, status="NOT_APPLICABLE", reason="AS4_PATH does not contain AS0")
        speaker_open = pcap["speaker_open"]
        dut_open = pcap.get("dut_open", {})
        if speaker_open.get("my_as") != binding["open"]["my_as"] or \
                speaker_open.get("bgp_identifier") != binding["open"]["bgp_identifier"] or \
                pcap["update"].get("attributes") != attrs:
            raise ExperimentError("actual OPEN or UPDATE differs from the binding/projection")
        speaker_cap = [item for item in speaker_open["capabilities"] if item.get("code") == 65]
        if len(speaker_cap) != four_octet or (four_octet and speaker_cap[0].get("value") !=
                bytes.fromhex(wire["packets"][0]["open"]["capabilities"][0]["value"]).hex(" ")):
            raise ExperimentError("speaker AS4 capability differs from the binding")
        negotiated = bool(speaker_cap) and any(
            item.get("code") == 65 for item in dut_open.get("capabilities", []))
        if negotiated != four_octet:
            raise ExperimentError("AS4 capability differs from the topology-derived binding")
        node = after["nodes"][binding["dut"]["node"]]
        baseline_node = before["nodes"][binding["dut"]["node"]]
        if before["collection"]["status"] != "COMPLETE" or not before["collection"]["stable"] or \
                probe["prefix"] in baseline_node.get("rib", {}) or \
                probe["prefix"] in baseline_node.get("adj_in", {}).get(
                    binding["transport"]["source_ip"], {}):
            raise ExperimentError("the input prefix already exists in the baseline")
        neighbors = [item for item in node["neighbors"]
                     if item.get("peer") == binding["transport"]["source_ip"]]
        if len(neighbors) != 1 or neighbors[0].get("session_state") != "established":
            raise ExperimentError("input session is not uniquely Established")
        received = node["adj_in"].get(binding["transport"]["source_ip"], {}).get(probe["prefix"], [])
        accepted = node["rib"].get(probe["prefix"], [])
        result.update(original_as_path=original, as4_path=extra, negotiated_four_octet=negotiated,
                      expected={"accepted": True,
                                "as_path": [{"type": 2, "asns": original}]},
                      actual={"accepted": bool(accepted),
                              "as_path": accepted[0]["as_path"] if len(accepted) == 1 else None})
        result["pre_policy_path_count"] = len(received)
        if len(received) > 1:
            raise ExperimentError("the pre-policy input path is ambiguous")
        if len(accepted) > 1 or not accepted or \
                accepted[0]["as_path"] != result["expected"]["as_path"] or \
                accepted[0]["peer"] != binding["transport"]["source_ip"] or \
                accepted[0]["valid"] is not True:
            return dict(result, status="CONSTRAINT_VIOLATION",
                        code="MALFORMED_AS4_PATH_NOT_DISCARDED")
    except (ExperimentError, KeyError, TypeError, ValueError, IndexError) as error:
        return dict(result, status="INCOMPLETE", reason=str(error))
    return dict(result, status="NO_VIOLATION")
