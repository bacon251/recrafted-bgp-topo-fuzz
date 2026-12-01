import copy
import hashlib
import ipaddress
from pathlib import Path
import shutil
import xml.etree.ElementTree as ET

from .as_path import decode_segments, encode_segments, seed_segments
from .errors import ExperimentError
from .jsonutil import read_json, semantic_sha256, write_json

LEAF_TAGS = {"Data", "Size", "Checksum", "Dynamic", "Padding"}
DEPENDS = {
    "MyAS": "SpeakerMyAS",
    "BGPIdentifier": "SpeakerBGPIdentifier",
    "AS4": "SpeakerAS4",
}
VARIANT_FIELDS = {
    "BGP_Message": "Type",
    "PathAttribute": "AttrType",
    "Capability": "CapabilityCode",
}


def require(condition, message):
    if not condition:
        raise ExperimentError(message)


def descendant(element, **criteria):
    for child in element.iter():
        if child is element:
            continue
        if all((child.tag == value if key == "tag" else child.get(key) == value)
               for key, value in criteria.items()):
            return child
    raise ExperimentError("missing template descendant: " + str(criteria))


def set_hex(element, value, byte_count):
    element.set("value", value.to_bytes(byte_count, "big").hex(" "))


def set_ip(element, address):
    set_hex(element, int(ipaddress.IPv4Address(address)), 4)


def keep_direct_children(element, names):
    for child in list(element):
        if child.get("name") not in names:
            element.remove(child)


def byte_length(element):
    if element.tag in LEAF_TAGS:
        bitlen = int(element.get("bitlen", "0"))
        return (bitlen + 7) // 8
    return sum(byte_length(child) for child in element)


def recalculate_sizes(packet):
    parents = {child: parent for parent in packet.iter() for child in parent}
    for size in [element for element in packet.iter() if element.tag == "Size"]:
        parent = parents[size]
        if parent.get("type") == "BGP_Header":
            length = byte_length(packet)
        elif parent.get("type") == "AIGPTLV":
            length = byte_length(parent)
        else:
            siblings = list(parent)
            following = siblings[siblings.index(size) + 1:]
            body = next((child for child in following if child.tag == "Block"), None)
            require(body is not None, "cannot infer Size body for " + str(size.get("name")))
            length = byte_length(body)
        require(length < 1 << int(size.get("bitlen")), "Size value overflows " + str(size.get("name")))
        set_hex(size, length, int(size.get("bitlen")) // 8)


def prepare_open(packet, binding, catalog):
    open_config = binding["open"]
    selected_capabilities = {
        catalog["labels"]["capability.four_octet_as"]["block"]
        for capability in open_config["capabilities"] if capability["code"] == 65
    }
    require(len(selected_capabilities) == len(open_config["capabilities"]),
            "only the four-octet AS capability is currently projected")
    capability_catalog = descendant(packet, tag="Block",
                                    type=catalog["open"]["capability_catalog_type"])
    keep_direct_children(capability_catalog, selected_capabilities)
    optional_parameter = descendant(packet, tag="Block", type="OptionalParameter")
    if not selected_capabilities:
        parent_of_optional = descendant(packet, tag="Block", type="OptionalParameters")
        parent_of_optional.remove(optional_parameter)
    for element in packet.iter():
        field_type = element.get("type")
        if field_type == "MyAS":
            set_hex(element, open_config["my_as"], 2)
        elif field_type == "BGPIdentifier":
            set_ip(element, open_config["bgp_identifier"])
        elif field_type == "HoldTime":
            set_hex(element, open_config["hold_time"], 2)
        elif field_type == "AS4":
            capability = next(item for item in open_config["capabilities"] if item["code"] == 65)
            set_hex(element, capability["as4"], 4)


def prepare_update(packet, binding, seed, catalog):
    attributes = descendant(packet, tag="Block", type="PathAttributes")
    segments = seed_segments(seed)
    four_octet = any(capability["code"] == 65 for capability in binding["open"]["capabilities"])
    require(four_octet or all(asn <= 65535 for segment in segments for asn in segment["asns"]),
            "four-octet AS_PATH requires the four-octet AS capability")
    encoded_path = encode_segments(segments, 4 if four_octet else 2)
    short_path = len(encoded_path) <= 255
    path_name = catalog["as_path"]["attribute_block" if short_path else "extended_attribute_block"]
    wanted = [path_name if name == catalog["as_path"]["attribute_block"] else name
              for name in catalog["labels"]["base.ipv4_unicast"]["path_attributes"]]
    if "med" in seed:
        wanted.append(catalog["labels"]["attribute.med"]["block"])
    if "aigp" in seed:
        wanted.append(catalog["labels"]["attribute.aigp"]["block"])
    selected = {name for name in wanted}
    keep_direct_children(attributes, selected)
    ordered = []
    for name in wanted:
        block = next(child for child in attributes if child.get("name") == name)
        ordered.append(block)
    for child in list(attributes):
        attributes.remove(child)
    for block in ordered:
        attributes.append(block)
    if "aigp" in seed:
        aigp = descendant(attributes, tag="Block", name=catalog["labels"]["attribute.aigp"]["block"])
        aigp_body = descendant(aigp, tag="Block", type="PathAttributeBody")
        keep_direct_children(aigp_body, {catalog["labels"]["attribute.aigp"]["metric_tlv"]})
        metric = descendant(aigp_body, tag="Data", type="AccumulatedIGPMetric")
        set_hex(metric, seed["aigp"], 8)
    as_path = descendant(attributes, tag="Block", name=path_name)
    body = descendant(as_path, tag="Block", type="PathAttributeBody")
    block_names = catalog["as_path"]["segment_blocks" if short_path else "extended_segment_blocks"]
    available = {child.get("name"): child for child in list(body)}
    require(all(name in available for name in block_names.values()),
            "AS_PATH catalog is missing a declared segment block")
    for child in list(body):
        body.remove(child)
    for segment_value in segments:
        segment = copy.deepcopy(available[block_names[str(segment_value["type"])]])
        set_hex(descendant(segment, tag="Data", type="SegmentType"), segment_value["type"], 1)
        as_numbers = [element for element in segment.iter("Data")
                      if element.get("type") == "ASNumber"]
        require(len(as_numbers) == 1, "AS_PATH catalog must contain one ASNumber placeholder")
        first = as_numbers[0]
        for _ in segment_value["asns"][1:]:
            segment.append(copy.deepcopy(first))
        as_numbers = [element for element in segment.iter("Data")
                      if element.get("type") == "ASNumber"]
        for element, asn in zip(as_numbers, segment_value["asns"]):
            element.set("bitlen", "32" if four_octet else "16")
            set_hex(element, asn, 4 if four_octet else 2)
        set_hex(descendant(segment, tag="Data", type="SegmentLength"),
                len(segment_value["asns"]), 1)
        body.append(segment)
    require(byte_length(body) == len(encoded_path), "AS_PATH template differs from typed segments")
    withdrawn = descendant(packet, tag="Block", type="WithdrawnRoutes")
    for child in list(withdrawn):
        withdrawn.remove(child)
    advertised = descendant(packet, tag="Block", type="AdvertisedNLRI")
    keep_direct_children(advertised, {catalog["labels"]["base.ipv4_unicast"]["nlri"]})
    network = ipaddress.IPv4Network(seed["prefix"])
    prefix_bytes = network.network_address.packed[:(network.prefixlen + 7) // 8]
    for element in packet.iter():
        field_type = element.get("type")
        if field_type == "Origin":
            set_hex(element, {"IGP": 0, "EGP": 1, "INCOMPLETE": 2}[seed["origin"]], 1)
        elif field_type == "NextHop":
            set_ip(element, seed["next_hop"])
        elif field_type == "Value32" and "med" in seed:
            set_hex(element, seed["med"], 4)
        elif field_type == "PrefixLength":
            set_hex(element, network.prefixlen, 1)
        elif field_type == "Prefix":
            element.set("value", prefix_bytes.hex(" "))
            element.set("bitlen", str(network.prefixlen))
    require(byte_length(packet) <= 4096, "valid UPDATE exceeds the BGP maximum message length")


def build_reference(template):
    reference = ET.Element("Reference")
    parents = {child: parent for parent in template.iter() for child in parent}
    groups = {}
    for element in template.iter():
        if element.tag in ("Packet", "Block"):
            groups.setdefault(element.get("type"), []).append(element)
    for parent_type in sorted(groups):
        series = ET.SubElement(reference, "PacketSeries", {"type": parent_type})
        variant_field = VARIANT_FIELDS.get(parent_type)
        variants = groups[parent_type] if variant_field else [None]
        for variant in variants:
            ref_packet = ET.SubElement(series, "Packet")
            members = [variant] if variant is not None else groups[parent_type]
            if variant_field:
                identifier = descendant(variant, tag="Data", type=variant_field)
                id_node = ET.SubElement(ref_packet, "Id", {
                    "type": variant_field, "bitlen": identifier.get("bitlen"),
                })
                ET.SubElement(id_node, "Value").text = identifier.get("value")
            for parent in members:
                for child in parent:
                    if child.tag == "Block":
                        if not ref_packet.findall("SubBlock[@type='%s']" % child.get("type")):
                            ET.SubElement(ref_packet, "SubBlock", {"type": child.get("type")})
                        continue
                    if child.tag not in ("Data", "Size"):
                        continue
                    field_type = child.get("type")
                    if ref_packet.findall("Para[@type='%s']" % field_type):
                        continue
                    attributes = {
                        "type": field_type, "mutation": "false",
                        "bitlen": child.get("bitlen", "0"),
                        "length": "variable" if field_type == "Prefix" else "fixed",
                    }
                    if child.tag == "Size":
                        siblings = list(parent)
                        if parent.get("type") in ("BGP_Header", "AIGPTLV"):
                            attributes["ref"] = "../.."
                        else:
                            following = siblings[siblings.index(child) + 1:]
                            body = next(item for item in following if item.tag == "Block")
                            attributes["ref"] = "../" + body.get("name")
                        attributes.update({"valueType": "byte", "endian": "big"})
                    if field_type in DEPENDS:
                        attributes["depend"] = DEPENDS[field_type]
                        attributes["endian"] = "big"
                    ET.SubElement(ref_packet, "Para", attributes)
    return reference


def build_resource(binding):
    target = ET.Element("Target", {
        "ip": binding["transport"]["target_ip"],
        "port": str(binding["transport"]["target_port"]),
        "device_name": binding["dut"]["node"] + "-" + binding["speaker"]["node"],
    })
    globals_element = ET.SubElement(target, "InitGlobals")
    for item in binding["init_globals"]:
        ET.SubElement(globals_element, "Global", {"key": item["key"], "value": item["value"]})
    return target


def resolve_init_globals(template, reference, resource):
    resolved = copy.deepcopy(template)
    globals_by_key = {item.get("key"): item.get("value")
                      for item in resource.find("InitGlobals").findall("Global")}
    consumed = set()
    records = []
    for para in reference.iter("Para"):
        key = para.get("depend")
        if not key:
            continue
        require(key in globals_by_key, "reference depend has no resource Global: " + key)
        consumed.add(key)
        fields = [element for element in resolved.iter()
                  if element.tag in LEAF_TAGS and element.get("type") == para.get("type")]
        require(len(fields) == 1, "depend %s must resolve to exactly one field, got %d" % (
            key, len(fields)))
        field = fields[0]
        bitlen = int(para.get("bitlen"))
        require(bitlen % 8 == 0 and int(field.get("bitlen")) == bitlen,
                "depend bitlen differs from its template field: " + key)
        try:
            value = int(globals_by_key[key], 10)
        except ValueError as error:
            raise ExperimentError("InitGlobal %s is not an unsigned decimal integer" % key) from error
        require(0 <= value < 1 << bitlen, "InitGlobal value overflows " + key)
        before = field.get("value")
        set_hex(field, value, bitlen // 8)
        records.append({"key": key, "field_type": para.get("type"), "bitlen": bitlen,
                        "before": before, "resolved": field.get("value")})
    require(consumed == set(globals_by_key),
            "unconsumed InitGlobals: " + ", ".join(sorted(set(globals_by_key) - consumed)))
    return resolved, records


def assemble_packet(packet):
    data = bytearray()
    leaves = [element for element in packet.iter() if element.tag in LEAF_TAGS]
    for index, element in enumerate(leaves):
        bitlen = int(element.get("bitlen", "0"))
        raw = bytes.fromhex(element.get("value", ""))
        require(len(raw) == (bitlen + 7) // 8,
                "field byte length differs from bitlen: " + str(element.get("name")))
        if bitlen % 8:
            require(index == len(leaves) - 1,
                    "non-byte-aligned field is only supported at the end of NLRI")
            padding = 8 - bitlen % 8
            require(raw[-1] & ((1 << padding) - 1) == 0,
                    "non-byte-aligned NLRI has nonzero padding bits")
        data.extend(raw)
    return bytes(data)


def parse_open(data):
    require(len(data) >= 29, "OPEN is too short")
    capabilities = []
    offset = 29
    while offset < len(data):
        require(offset + 2 <= len(data), "truncated OPEN optional parameter")
        param_type = data[offset]
        param_length = data[offset + 1]
        param_end = offset + 2 + param_length
        require(param_end <= len(data), "OPEN optional parameter length exceeds message")
        require(param_type == 2, "base OPEN only supports capability optional parameters")
        capability_offset = offset + 2
        while capability_offset < param_end:
            require(capability_offset + 2 <= param_end, "truncated OPEN capability")
            code = data[capability_offset]
            length = data[capability_offset + 1]
            value_start = capability_offset + 2
            value_end = value_start + length
            require(value_end <= param_end, "OPEN capability length exceeds parameter")
            capabilities.append({"code": code, "value": data[value_start:value_end].hex(" ")})
            capability_offset = value_end
        offset = param_end
    return {
        "version": data[19],
        "my_as": int.from_bytes(data[20:22], "big"),
        "hold_time": int.from_bytes(data[22:24], "big"),
        "bgp_identifier": str(ipaddress.IPv4Address(data[24:28])),
        "optional_parameter_length": data[28],
        "optional_parameter_bytes": data[29:].hex(" "),
        "capabilities": capabilities,
    }


def parse_ipv4_nlri(data):
    prefixes = []
    offset = 0
    while offset < len(data):
        prefix_length = data[offset]
        require(prefix_length <= 32, "IPv4 NLRI prefix length exceeds 32")
        size = (prefix_length + 7) // 8
        require(offset + 1 + size <= len(data), "truncated IPv4 NLRI")
        packed = data[offset + 1:offset + 1 + size]
        packed += bytes(4 - len(packed))
        prefixes.append(str(ipaddress.IPv4Network((ipaddress.IPv4Address(packed), prefix_length))))
        offset += 1 + size
    return prefixes


def make_withdraw(nlri):
    require(isinstance(nlri, (bytes, bytearray)) and nlri, "withdraw requires NLRI")
    parse_ipv4_nlri(bytes(nlri))
    return b"\xff" * 16 + (23 + len(nlri)).to_bytes(2, "big") + b"\x02" + \
        len(nlri).to_bytes(2, "big") + bytes(nlri) + b"\x00\x00"


def parse_update(data, four_octet):
    require(len(data) >= 23, "UPDATE is too short")
    withdrawn = int.from_bytes(data[19:21], "big")
    total_attributes = int.from_bytes(data[21:23], "big")
    require(23 + withdrawn + total_attributes <= len(data), "UPDATE lengths exceed message size")
    require(withdrawn == 0, "base projector expects no withdrawn routes")
    offset = 23 + withdrawn
    end = offset + total_attributes
    attributes = []
    while offset < end:
        require(offset + 3 <= end, "truncated path attribute")
        flags = data[offset]
        attr_type = data[offset + 1]
        extended = bool(flags & 0x10)
        length_size = 2 if extended else 1
        length = int.from_bytes(data[offset + 2:offset + 2 + length_size], "big")
        value_start = offset + 2 + length_size
        value_end = value_start + length
        require(value_end <= end, "path attribute length exceeds attribute region")
        attributes.append((flags, attr_type, data[value_start:value_end]))
        offset = value_end
    require(offset == end, "attribute region has trailing bytes")
    require([item[1] for item in attributes] in ([1, 2, 3], [1, 2, 3, 4], [1, 2, 3, 26],
            [1, 2, 3, 4, 26]),
            "UPDATE must contain ORIGIN, AS_PATH, NEXT_HOP and optional MED/AIGP in canonical order")
    as_path = attributes[1][2]
    width = 4 if four_octet else 2
    segments = decode_segments(as_path, width)
    next_hop = attributes[2][2]
    require(len(next_hop) == 4, "NEXT_HOP must be four bytes")
    med = None
    if len(attributes) >= 4 and attributes[3][1] == 4:
        med = attributes[3][2]
        require(len(med) == 4, "MED must be four bytes")
        med = int.from_bytes(med, "big")
    aigp_metric = None
    if attributes[-1][1] == 26:
        aigp = attributes[-1][2]
        require(len(aigp) >= 3 and aigp[0] == 1, "AIGP must start with a metric TLV")
        tlv_length = int.from_bytes(aigp[1:3], "big")
        require(tlv_length == 11 and len(aigp) == 11, "AIGP metric TLV must have length 11")
        aigp_metric = int.from_bytes(aigp[3:11], "big")
    nlri = data[end:]
    require(nlri, "UPDATE has no NLRI")
    prefixes = parse_ipv4_nlri(nlri)
    require(len(prefixes) == 1, "base projector expects exactly one NLRI")
    prefix = prefixes[0]
    result = {
        "attributes": [{"flags": flags, "type": attr_type, "value": value.hex(" ")}
                       for flags, attr_type, value in attributes],
        "as_path_segments": segments,
        "next_hop": str(ipaddress.IPv4Address(next_hop)),
        "med": med,
        "aigp": aigp_metric,
        "prefix": prefix,
    }
    if len(segments) == 1 and segments[0]["type"] == 2:
        result["as_path"] = segments[0]["asns"]
    return result


def parse_malformed_update(data, allow_partial=False):
    require(len(data) >= 23, "malformed UPDATE is too short")
    withdrawn = int.from_bytes(data[19:21], "big")
    withdrawn_end = 21 + withdrawn
    require(withdrawn_end + 2 <= len(data), "withdrawn routes exceed message size")
    total_attributes = int.from_bytes(data[withdrawn_end:withdrawn_end + 2], "big")
    offset = withdrawn_end + 2
    require(offset + total_attributes <= len(data), "UPDATE lengths exceed message size")
    end = offset + total_attributes
    attributes = []
    errors = []
    while offset < end:
        if offset + 3 > end:
            require(allow_partial, "truncated path attribute")
            errors.append("truncated path attribute")
            break
        flags = data[offset]
        attr_type = data[offset + 1]
        extended = bool(flags & 0x10)
        length_size = 2 if extended else 1
        length = int.from_bytes(data[offset + 2:offset + 2 + length_size], "big")
        value_start = offset + 2 + length_size
        value_end = value_start + length
        if value_end > end:
            require(allow_partial, "path attribute length exceeds attribute region")
            attributes.append({"flags": flags, "type": attr_type,
                               "value": data[value_start:end].hex(" "), "truncated": True})
            errors.append("path attribute length exceeds attribute region")
            offset = end
            break
        attributes.append({"flags": flags, "type": attr_type,
                           "value": data[value_start:value_end].hex(" ")})
        offset = value_end
    require(allow_partial or offset == end, "attribute region has trailing bytes")
    return {"attributes": attributes, "withdrawn_hex": data[21:withdrawn_end].hex(" "),
            "nlri_hex": data[end:].hex(" "), "complete": not errors, "errors": errors}


def wire_records(sequence, binding, seed):
    packets = []
    for index, packet in enumerate(sequence.findall("Packet")):
        data = assemble_packet(packet)
        require(len(data) >= 19 and data[:16] == b"\xff" * 16,
                "BGP packet has no valid Marker/header")
        require(int.from_bytes(data[16:18], "big") == len(data),
                "BGP Header Length differs from assembled bytes")
        record = {"index": index, "name": packet.get("name"), "type": data[18],
                  "length": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                  "hex": data.hex(" ")}
        if data[18] == 1:
            record["open"] = parse_open(data)
        elif data[18] == 2:
            if "malformed" in seed:
                record["update"] = parse_malformed_update(
                    data, allow_partial=seed.get("malformed", {}).get("raw_update_hex") is not None)
            else:
                record["update"] = parse_update(data, any(
                    capability["code"] == 65 for capability in binding["open"]["capabilities"]))
        packets.append(record)
    require([record["type"] for record in packets] == [1, 4, 2],
            "base Sequence must be OPEN, KEEPALIVE, UPDATE")
    open_record = packets[0]["open"]
    require(open_record["my_as"] == binding["open"]["my_as"], "wire OPEN MyAS mismatch")
    require(open_record["bgp_identifier"] == binding["open"]["bgp_identifier"],
            "wire OPEN BGPIdentifier mismatch")
    require(open_record["version"] == 4, "wire OPEN version mismatch")
    require(open_record["hold_time"] == binding["open"]["hold_time"], "wire HoldTime mismatch")
    require(open_record["optional_parameter_length"] == len(bytes.fromhex(
        open_record["optional_parameter_bytes"])), "OPEN optional parameter length mismatch")
    expected_capabilities = []
    for capability in binding["open"]["capabilities"]:
        if capability["code"] == 65:
            expected_capabilities.append({"code": 65, "value": capability["as4"].to_bytes(4, "big").hex(" ")})
    require(open_record["capabilities"] == expected_capabilities,
            "wire OPEN capabilities/AS4 differ from binding")
    require(packets[1]["length"] == 19, "KEEPALIVE must be exactly 19 bytes")
    update = packets[2]["update"]
    if "malformed" not in seed:
        require(update["as_path_segments"] == seed_segments(seed),
                "wire structured AS_PATH differs from seed")
        require(update["next_hop"] == seed["next_hop"], "wire NEXT_HOP differs from seed")
        if "med" in seed:
            require(update["med"] == seed["med"], "wire MED differs from seed")
        if "aigp" in seed:
            require(update["aigp"] == seed["aigp"], "wire AIGP metric differs from seed")
        require(update["prefix"] == seed["prefix"], "wire NLRI differs from seed")
    sequence_bytes = b"".join(bytes.fromhex(record["hex"]) for record in packets)
    return packets, hashlib.sha256(sequence_bytes).hexdigest()


def write_xml(path, root):
    tree = ET.ElementTree(root)
    ET.indent(tree, space="  ")
    path.parent.mkdir(parents=True, exist_ok=True)
    tree.write(path, encoding="utf-8", xml_declaration=True)


def file_sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def reference_shape(reference):
    shape = {}
    for series in reference.findall("PacketSeries"):
        variants = {}
        for packet in series.findall("Packet"):
            identifier = packet.find("Id")
            key = (identifier.get("type"), identifier.findtext("Value")) if identifier is not None \
                else (None, None)
            paras = set()
            for para in packet.findall("Para"):
                paras.add(tuple(sorted((name, value) for name, value in para.attrib.items()
                                       if para.get("type") != "Prefix" or name != "bitlen")))
            subblocks = {block.get("type") for block in packet.findall("SubBlock")}
            variants[key] = (paras, subblocks)
        shape[series.get("type")] = variants
    return shape


def reference_subset(required, superset):
    required_shape = reference_shape(required)
    superset_shape = reference_shape(superset)
    for series_type, variants in required_shape.items():
        if series_type not in superset_shape:
            return False
        for key, (paras, subblocks) in variants.items():
            if key not in superset_shape[series_type]:
                return False
            superset_paras, superset_subblocks = superset_shape[series_type][key]
            if not paras.issubset(superset_paras) or not subblocks.issubset(superset_subblocks):
                return False
    return True


def project_fuzzer(compiled, output, catalog_dir=None):
    compiled = Path(compiled)
    output = Path(output)
    if output.exists() and any(output.iterdir()):
        raise ExperimentError("output directory is not empty: " + str(output))
    binding = read_json(compiled / "fuzzer-binding.json")
    materialized = read_json(compiled / "materialized.json")
    require(binding["experiment_sha256"] == materialized["experiment_sha256"],
            "FuzzerBinding and materialized experiment hashes differ")
    catalog_dir = Path(catalog_dir) if catalog_dir else Path(__file__).resolve().parent / "assets" / "bgp"
    catalog = read_json(catalog_dir / "catalog.json")
    source = read_json(catalog_dir / "source.json")
    template_path = catalog_dir / catalog["template"]
    require(file_sha256(template_path) == source["template_sha256"], "vendored template hash mismatch")
    require(file_sha256(catalog_dir / catalog["response"]) == source["response_sha256"],
            "vendored response hash mismatch")
    catalog_root = ET.parse(template_path).getroot()
    packets = {packet.get("name"): packet for packet in catalog_root.findall("Packet")}
    for key in ("open", "keepalive", "update"):
        require(catalog["packets"][key] in packets, "catalog is missing packet " + key)
    output.mkdir(parents=True, exist_ok=True)
    resource = build_resource(binding)
    write_xml(output / "resource.xml", resource)
    shutil.copyfile(catalog_dir / catalog["response"], output / "response.xml")
    prepared = []
    for index, seed in enumerate(binding["seeds"]):
        sequence = ET.Element("Sequence")
        for key in ("open", "keepalive", "update"):
            sequence.append(copy.deepcopy(packets[catalog["packets"][key]]))
        prepare_open(sequence.findall("Packet")[0], binding, catalog)
        prepare_update(sequence.findall("Packet")[2], binding, seed, catalog)
        for packet_index, packet in enumerate(sequence.findall("Packet")):
            packet.set("delay", "100" if packet_index < 2 else "1000")
            recalculate_sizes(packet)
        prepared.append((index, seed, sequence, build_reference(sequence)))
    reference = next((candidate for _, _, _, candidate in prepared
                      if all(reference_subset(required, candidate)
                             for _, _, _, required in prepared)), None)
    require(reference is not None,
            "seed references have incompatible encodings and must be split into another ConfigurationGroup")
    write_xml(output / "reference.xml", reference)
    seed_manifests = []
    for index, seed, sequence, _ in prepared:
        resolved, consumption = resolve_init_globals(sequence, reference, resource)
        for packet in resolved.findall("Packet"):
            recalculate_sizes(packet)
        seed_dir = output / "seeds" / seed["id"]
        template_file = seed_dir / "template.xml"
        resolved_file = seed_dir / "resolved.xml"
        write_xml(template_file, sequence)
        write_xml(resolved_file, resolved)
        wires, sequence_hash = wire_records(resolved, binding, seed)
        write_json(seed_dir / "wire.json", {
            "schema_version": "bgptopofuzz.wire-evidence/v1",
            "probe": seed["id"], "sequence_sha256": sequence_hash, "packets": wires,
        })
        replay_path = output / "templates" / ("%03d-%s.xml" % (index, seed["id"]))
        replay_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(template_file, replay_path)
        seed_manifests.append({
            "probe": seed["id"], "template": str(template_file.relative_to(output)),
            "resolved": str(resolved_file.relative_to(output)),
            "replay_template": str(replay_path.relative_to(output)),
            "template_sha256": file_sha256(template_file),
            "resolved_sha256": file_sha256(resolved_file),
            "sequence_sha256": sequence_hash,
            "global_consumption": consumption,
        })
    manifest = {
        "schema_version": "bgptopofuzz.fuzzer-projection/v1",
        "binding_sha256": binding["binding_sha256"],
        "protocol_source": source,
        "resource_sha256": file_sha256(output / "resource.xml"),
        "reference_sha256": file_sha256(output / "reference.xml"),
        "response_sha256": file_sha256(output / "response.xml"),
        "ordered_seeds": seed_manifests,
        "mutation_enabled": False,
        "wire_validated": True,
        "live_pcap_validated": False,
    }
    manifest["projection_sha256"] = semantic_sha256(manifest)
    write_json(output / "manifest.json", manifest)
    return manifest
