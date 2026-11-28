import copy
import hashlib
import ipaddress
from pathlib import Path
import shutil
import xml.etree.ElementTree as ET

from .attributes import validate_preservation_declaration
from .errors import ExperimentError
from .fuzzer import descendant, recalculate_sizes, wire_records, write_xml
from .jsonutil import read_json, semantic_sha256, write_json


def multi_nlri_bytes(binding, seed_id, case):
    probe_ids = case.get("nlri_probes")
    if probe_ids is None:
        return None
    if not isinstance(probe_ids, list) or len(probe_ids) < 2 or \
            len(set(probe_ids)) != len(probe_ids) or seed_id not in probe_ids:
        raise ExperimentError("multi-NLRI probes must uniquely include the selected seed")
    seeds = {item["id"]: item for item in binding["seeds"]}
    if any(probe_id not in seeds for probe_id in probe_ids):
        raise ExperimentError("multi-NLRI probe is not present in FuzzerBinding")
    prefixes = [seeds[probe_id]["prefix"] for probe_id in probe_ids]
    if len(set(prefixes)) != len(prefixes):
        raise ExperimentError("multi-NLRI prefixes must be unique")
    encoded = bytearray()
    for prefix in prefixes:
        network = ipaddress.IPv4Network(prefix)
        encoded.append(network.prefixlen)
        encoded.extend(network.network_address.packed[:(network.prefixlen + 7) // 8])
    return bytes(encoded)


def raw_attribute(attribute, index):
    flags = attribute["flags"]
    attr_type = attribute["type"]
    value = attribute.get("value", "")
    if type(flags) is not int or not 0 <= flags <= 255:
        raise ExperimentError("malformed attribute flags must be one octet")
    if type(attr_type) is not int or not 0 <= attr_type <= 255:
        raise ExperimentError("malformed attribute type must be one octet")
    try:
        raw = bytes.fromhex(value)
    except ValueError as error:
        raise ExperimentError("malformed attribute value is not hexadecimal") from error
    block = ET.Element("Block", {"type": "PathAttribute", "name": "MalformedAttribute%d" % index})
    ET.SubElement(block, "Data", {"type": "AttrFlags", "value": "%02x" % flags, "bitlen": "8"})
    ET.SubElement(block, "Data", {"type": "AttrType", "value": "%02x" % attr_type, "bitlen": "8"})
    ET.SubElement(block, "Size", {"type": "AttrLength", "value": "00", "bitlen": "8"})
    body = ET.SubElement(block, "Block", {"type": "PathAttributeBody"})
    if raw:
        ET.SubElement(body, "Data", {"type": "RawValue", "value": raw.hex(" "),
                                     "bitlen": str(len(raw) * 8)})
    return block


def project_malformed_case(compiled, projection, case, output):
    case = dict(case)
    compiled = Path(compiled).resolve()
    projection = Path(projection).resolve()
    output = Path(output).resolve()
    if output.exists() and any(output.iterdir()):
        raise ExperimentError("output directory is not empty: " + str(output))
    validate_preservation_declaration(case)
    shutil.copytree(projection, output)
    for required in ("id", "disposition"):
        if required not in case:
            raise ExperimentError("malformed case lacks " + required)
    if "raw_update_hex" not in case and "raw_attributes" not in case and "nlri_probes" not in case:
        raise ExperimentError("malformed case lacks raw_attributes")
    if "nlri_probes" in case and case["disposition"] != "valid":
        raise ExperimentError("malformed multi-NLRI combinations are not implemented")
    if "raw_update_hex" in case and (case.get("raw_attributes") or
            case.get("include_base_attributes") or "nlri_hex" in case or
            "nlri_probes" in case):
        raise ExperimentError("raw UPDATE cannot be combined with field-level projection")
    if "nlri_hex" in case and "nlri_probes" in case:
        raise ExperimentError("multi-NLRI probes cannot be combined with raw NLRI")
    seed_id = case.get("seed", "P-ALLOW")
    manifest_path = output / "manifest.json"
    manifest = read_json(manifest_path)
    entry = next(item for item in manifest["ordered_seeds"] if item["probe"] == seed_id)
    binding = read_json(compiled / "fuzzer-binding.json")
    seed = next(item for item in binding["seeds"] if item["id"] == seed_id)
    multi_nlri = multi_nlri_bytes(binding, seed_id, case)
    if multi_nlri is not None:
        case["nlri_hex"] = multi_nlri.hex(" ")
    base_path = output / "seeds" / seed_id / "base.xml"
    if entry.get("malformed") and not base_path.is_file() and "raw_update_hex" not in case:
        raise ExperimentError("cannot restore a custom projection without its base template")
    if not base_path.is_file():
        shutil.copyfile(projection / entry["template"], base_path)
    entry["base_template"] = str(base_path.relative_to(output))
    entry["base_template_sha256"] = hashlib.sha256(base_path.read_bytes()).hexdigest()
    seed["malformed"] = case
    resolved_path = output / entry["resolved"]
    template_path = output / entry["template"]
    replay_path = output / entry["replay_template"]
    for path in {resolved_path, template_path, replay_path}:
        root = ET.parse(path).getroot()
        packet = root.findall("Packet")[-1]
        if "raw_update_hex" in case:
            try:
                raw_update = bytes.fromhex(case["raw_update_hex"])
            except ValueError as error:
                raise ExperimentError("raw UPDATE is not hexadecimal") from error
            for child in list(packet):
                packet.remove(child)
            ET.SubElement(packet, "Data", {
                "type": "RawMessage", "value": raw_update.hex(" "),
                "bitlen": str(len(raw_update) * 8)})
        else:
            attributes = descendant(packet, tag="Block", type="PathAttributes")
            custom_types = {attribute["type"] for attribute in case.get("raw_attributes", [])}
            include_base = case.get("include_base_attributes", False)
            if include_base:
                base_root = ET.parse(base_path).getroot()
                base_attributes = descendant(base_root.findall("Packet")[-1],
                                             tag="Block", type="PathAttributes")
                for child in list(attributes):
                    attributes.remove(child)
                for child in base_attributes:
                    attributes.append(copy.deepcopy(child))
            for child in list(attributes):
                type_node = child.find("Data[@type='AttrType']")
                if type_node is None:
                    raise ExperimentError("projected path attribute has no AttrType")
                child_type = int(type_node.get("value"), 16)
                if not include_base or child_type in custom_types:
                    attributes.remove(child)
            for index, attribute in enumerate(case.get("raw_attributes", [])):
                attributes.append(raw_attribute(attribute, index))
            if "nlri_hex" in case:
                nlri = descendant(packet, tag="Block", type="AdvertisedNLRI")
                for child in list(nlri):
                    nlri.remove(child)
                if case["nlri_hex"] is not None:
                    raw_nlri = bytes.fromhex(case["nlri_hex"])
                    ET.SubElement(nlri, "Data", {"type": "RawNLRI", "value": raw_nlri.hex(" "),
                                                 "bitlen": str(len(raw_nlri) * 8)})
        for sequence_packet in root.findall("Packet"):
            sequence_packet.set("timeout", "5000")
        recalculate_sizes(packet)
        write_xml(path, root)
    resolved = ET.parse(resolved_path).getroot()
    wires, sequence_hash = wire_records(resolved, binding, seed)
    write_json(output / "seeds" / seed_id / "wire.json", {
        "schema_version": "bgptopofuzz.wire-evidence/v1",
        "probe": seed_id,
        "sequence_sha256": sequence_hash,
        "packets": wires,
    })
    entry["sequence_sha256"] = sequence_hash
    entry["resolved_sha256"] = hashlib.sha256(resolved_path.read_bytes()).hexdigest()
    entry["template_sha256"] = hashlib.sha256(template_path.read_bytes()).hexdigest()
    entry["malformed"] = case
    if case.get("include_base_probes", False):
        manifest["ordered_seeds"] = [entry if item["probe"] == seed_id else item
                                     for item in manifest["ordered_seeds"]]
    else:
        manifest["ordered_seeds"] = [entry]
    manifest["mutation_enabled"] = True
    manifest.pop("projection_sha256", None)
    manifest["projection_sha256"] = semantic_sha256(manifest)
    write_json(manifest_path, manifest)
    write_json(output / "case.json", case)
    return manifest
