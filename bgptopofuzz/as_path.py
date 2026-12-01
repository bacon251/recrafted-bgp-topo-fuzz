from .errors import ExperimentError


SEGMENT_TYPES = {
    "AS_SET": 1,
    "AS_SEQUENCE": 2,
    "AS_CONFED_SEQUENCE": 3,
    "AS_CONFED_SET": 4,
}


def canonical_segments(value, context="AS_PATH", named_types=False, legal=False):
    if not isinstance(value, list) or legal and not value:
        raise ExperimentError(context + " must be a non-empty segment list" if legal
                              else context + " must be a segment list")
    result = []
    for index, segment in enumerate(value):
        location = "%s[%d]" % (context, index)
        if not isinstance(segment, dict) or set(segment) != {"type", "asns"}:
            raise ExperimentError(location + " must contain exactly type and asns")
        if named_types:
            if isinstance(segment["type"], str) and segment["type"] in SEGMENT_TYPES:
                kind = SEGMENT_TYPES[segment["type"]]
            elif type(segment["type"]) is int and segment["type"] in SEGMENT_TYPES.values():
                kind = segment["type"]
            else:
                raise ExperimentError(location + ".type must name or number a supported AS_PATH segment")
        else:
            kind = segment["type"]
            if type(kind) is not int or kind not in SEGMENT_TYPES.values():
                raise ExperimentError(location + " has an unsupported AS_PATH segment type")
        asns = segment["asns"]
        if not isinstance(asns, list) or legal and not asns:
            raise ExperimentError(location + ".asns must be a non-empty list" if legal
                                  else location + ".asns must be a list")
        if len(asns) > 255 or any(type(asn) is not int or
                                  not (1 if legal else 0) <= asn <= 4294967295 for asn in asns):
            raise ExperimentError(location + ".asns has an invalid count or ASN")
        if kind in (1, 4):
            asns = sorted(asns)
        result.append({"type": kind, "asns": list(asns)})
    return result


def normalize_declared_segments(value, context):
    return canonical_segments(value, context, named_types=True, legal=True)


def seed_segments(seed):
    if "as_path" in seed and "as_path_segments" in seed:
        raise ExperimentError("as_path and as_path_segments are mutually exclusive")
    if "as_path_segments" in seed:
        return canonical_segments(seed["as_path_segments"], "as_path_segments", legal=True)
    if "as_path" not in seed:
        raise ExperimentError("probe has no AS_PATH representation")
    return canonical_segments([{"type": 2, "asns": seed["as_path"]}],
                              "as_path", legal=True)


def observed_segments(path):
    attributes = [attribute for attribute in path.get("attrs", [])
                  if attribute.get("type") == 2]
    if len(attributes) != 1 or not isinstance(attributes[0].get("as_paths"), list):
        raise ExperimentError("AS_PATH requires exactly one complete observed attribute")
    segments = []
    for segment in attributes[0]["as_paths"]:
        if not isinstance(segment, dict) or segment.get("num") != len(segment.get("asns", [])):
            raise ExperimentError("incomplete AS_PATH segment evidence")
        if segment.get("segment_type") not in SEGMENT_TYPES.values() or \
                not isinstance(segment.get("asns"), list) or any(
                    type(asn) is not int for asn in segment["asns"]):
            raise ExperimentError("incomplete AS_PATH segment evidence")
        segments.append({"type": segment["segment_type"], "asns": segment["asns"]})
    return canonical_segments(segments, "observed AS_PATH")


def policy_text(segments):
    delimiters = {1: ("{", "}"), 2: ("", ""), 3: ("(", ")"), 4: ("[", "]")}
    separators = {1: ",", 2: " ", 3: " ", 4: ","}
    parts = []
    for segment in canonical_segments(segments):
        kind = segment["type"]
        left, right = delimiters[kind]
        parts.append(left + separators[kind].join(str(asn) for asn in segment["asns"]) + right)
    return " ".join(parts)


def decode_segments(data, width):
    if not isinstance(data, bytes) or width not in (2, 4):
        raise ExperimentError("AS_PATH requires bytes and a two/four-octet encoding width")
    result = []
    offset = 0
    while offset < len(data):
        if offset + 2 > len(data):
            raise ExperimentError("truncated AS_PATH segment header")
        kind, count = data[offset], data[offset + 1]
        if kind not in SEGMENT_TYPES.values():
            raise ExperimentError("unsupported AS_PATH segment type")
        end = offset + 2 + count * width
        if end > len(data):
            raise ExperimentError("truncated AS_PATH segment")
        result.append({"type": kind, "asns": [
            int.from_bytes(data[offset + 2 + index * width:offset + 2 + (index + 1) * width], "big")
            for index in range(count)]})
        offset = end
    return canonical_segments(result, "wire AS_PATH")


def encode_segments(segments, width):
    if width not in (2, 4):
        raise ExperimentError("AS_PATH encoding width must be two or four octets")
    encoded = bytearray()
    for segment in canonical_segments(segments, legal=True):
        encoded.extend([segment["type"], len(segment["asns"])])
        for asn in segment["asns"]:
            encoded.extend(asn.to_bytes(width, "big"))
    if len(encoded) > 65535:
        raise ExperimentError("AS_PATH exceeds the extended attribute length")
    return bytes(encoded)
