import hashlib
from pathlib import Path
import shutil
import xml.etree.ElementTree as ET

from .errors import ExperimentError
from .fuzzer import descendant, recalculate_sizes, wire_records, write_xml
from .jsonutil import read_json, semantic_sha256, write_json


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
    compiled = Path(compiled).resolve()
    projection = Path(projection).resolve()
    output = Path(output).resolve()
    if output.exists() and any(output.iterdir()):
        raise ExperimentError("output directory is not empty: " + str(output))
    shutil.copytree(projection, output)
    for required in ("id", "raw_attributes", "disposition"):
        if required not in case:
            raise ExperimentError("malformed case lacks " + required)
    seed_id = case.get("seed", "P-ALLOW")
    manifest_path = output / "manifest.json"
    manifest = read_json(manifest_path)
    entry = next(item for item in manifest["ordered_seeds"] if item["probe"] == seed_id)
    binding = read_json(compiled / "fuzzer-binding.json")
    seed = next(item for item in binding["seeds"] if item["id"] == seed_id)
    seed["malformed"] = case
    resolved_path = output / entry["resolved"]
    template_path = output / entry["template"]
    replay_path = output / entry["replay_template"]
    for path in {resolved_path, template_path, replay_path}:
        root = ET.parse(path).getroot()
        packet = root.findall("Packet")[-1]
        attributes = descendant(packet, tag="Block", type="PathAttributes")
        custom_types = {attribute["type"] for attribute in case["raw_attributes"]}
        include_base = case.get("include_base_attributes", False)
        for child in list(attributes):
            type_node = child.find("Data[@type='AttrType']")
            child_type = int(type_node.get("value"), 16) if type_node is not None else None
            if not include_base or child_type in custom_types:
                attributes.remove(child)
        for index, attribute in enumerate(case["raw_attributes"]):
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
