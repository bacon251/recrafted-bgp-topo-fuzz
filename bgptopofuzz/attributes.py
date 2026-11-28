from .errors import ExperimentError
from .fuzzer import parse_ipv4_nlri, parse_malformed_update


def validate_preservation_declaration(case):
    types = case.get("preserve_path_attributes", [])
    allow_partial = case.get("allow_partial_change", [])
    for values in (types, allow_partial):
        if not isinstance(values, list) or any(type(kind) is not int or not 0 <= kind <= 255
                                               for kind in values) or len(set(values)) != len(values):
            raise ExperimentError("attribute preservation declarations must contain unique type octets")
    if not set(allow_partial).issubset(types):
        raise ExperimentError("Partial-bit allowance must refer to a declared attribute")
    if types and case.get("disposition") != "valid":
        raise ExperimentError("attribute preservation is only supported for valid inputs")


def _path_attributes(messages, prefix, attribute_types, allow_partial):
    values = {kind: [] for kind in attribute_types}
    path_seen = False
    for message in messages:
        if len(message) < 19 or message[18] != 2:
            continue
        decoded = parse_malformed_update(message)
        if not decoded["complete"] or decoded["errors"]:
            raise ExperimentError("attribute preservation requires a complete UPDATE decode")
        if prefix not in parse_ipv4_nlri(bytes.fromhex(decoded["nlri_hex"])):
            continue
        path_seen = True
        for kind in attribute_types:
            matches = [item for item in decoded["attributes"] if item["type"] == kind]
            if len(matches) > 1:
                raise ExperimentError("valid UPDATE contains duplicate path-attribute types")
            if matches:
                mask = 0xef if kind not in allow_partial else 0xcf
                values[kind].append((matches[0]["flags"] & mask,
                                     bytes.fromhex(matches[0]["value"]).hex(" ")))
    for kind in attribute_types:
        values[kind] = sorted(set(values[kind]))
    return path_seen, values


def declared_attribute_wire_rule(case, received_messages, transmitted_messages, prefix):
    types = case.get("preserve_path_attributes", [])
    if not types or case.get("disposition") != "valid":
        return None
    allow_partial = set(case.get("allow_partial_change", []))
    try:
        received_seen, expected = _path_attributes(received_messages, prefix, types, allow_partial)
        transmitted_seen, actual = _path_attributes(transmitted_messages, prefix, types, allow_partial)
    except (ExperimentError, ValueError, KeyError, TypeError) as error:
        return {"rule": "R5:DECLARED_ATTRIBUTE_WIRE_PRESERVATION", "prefix": prefix,
                "status": "INCOMPLETE", "issues": [str(error)]}
    rules = []
    for kind in types:
        if not received_seen or not expected[kind]:
            status = "INCOMPLETE"
            reason = "declared input path or attribute was not observed"
        elif len(expected[kind]) != 1:
            status = "INCOMPLETE"
            reason = "input does not identify one attribute state"
        elif not transmitted_seen:
            status = "INCOMPLETE"
            reason = "no transmitted UPDATE for the selected path"
        elif len(actual[kind]) > 1:
            status = "INCOMPLETE"
            reason = "multiple output attribute states cannot be attributed to one input event"
        else:
            status = "SATISFIED" if actual[kind] == expected[kind] else "CONSTRAINT_VIOLATION"
            reason = None
        rules.append({"attribute": kind, "status": status, "expected": expected[kind],
                      "actual": actual[kind], "reason": reason})
    status = "CONSTRAINT_VIOLATION" if any(item["status"] == "CONSTRAINT_VIOLATION"
                                           for item in rules) else \
        "INCOMPLETE" if any(item["status"] == "INCOMPLETE" for item in rules) else "SATISFIED"
    return {"rule": "R5:DECLARED_ATTRIBUTE_WIRE_PRESERVATION", "prefix": prefix,
            "status": status, "rules": rules}
