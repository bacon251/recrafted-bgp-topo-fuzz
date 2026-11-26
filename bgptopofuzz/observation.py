import ipaddress

SCHEMA = "bgptopofuzz.observation/v1"
PATH_KEYS = (
    "prefix", "peer", "table", "afi", "safi", "path_id", "best", "valid", "filtered",
    "as_path", "origin", "next_hops", "local_pref", "med", "aigp", "communities", "raw",
)


class ObservationError(ValueError):
    pass


def view(node, name, peer=None, semantics=None):
    status = node.get("view_status", {}).get(name)
    if status != "OBSERVED":
        raise ObservationError("%s view %s is not OBSERVED: %s" % (
            node.get("name", "unknown"), name, status))
    if name == "adj_in" and semantics != "PRE_POLICY":
        raise ObservationError("Adj-In semantics must be PRE_POLICY, got %r" % semantics)
    table = node.get(name)
    if not isinstance(table, dict):
        raise ObservationError("%s view %s is not an object" % (node.get("name", "unknown"), name))
    if peer is None:
        return table
    if peer not in table:
        raise ObservationError("%s view %s has no configured peer %s" % (
            node.get("name", "unknown"), name, peer))
    if not isinstance(table[peer], dict):
        raise ObservationError("%s view %s peer %s is not an object" % (
            node.get("name", "unknown"), name, peer))
    return table[peer]


def paths(table, prefix):
    result = table.get(prefix, [])
    if not isinstance(result, list):
        raise ObservationError("prefix %s does not contain a path list" % prefix)
    for path in result:
        missing = set(PATH_KEYS) - set(path)
        if missing:
            raise ObservationError("path %s lacks fields: %s" % (
                prefix, ", ".join(sorted(missing))))
        if path["prefix"] != prefix:
            raise ObservationError("path prefix identity differs from its table key")
        if path["afi"] != "ipv4" or path["safi"] != "unicast":
            raise ObservationError("only IPv4 unicast observations are supported")
        try:
            ipaddress.ip_network(prefix, strict=True)
        except ValueError as error:
            raise ObservationError(str(error)) from error
    return result


def unique_path(candidates, description, path_id=None):
    if path_id is not None:
        candidates = [path for path in candidates if path.get("path_id") == path_id]
    if len(candidates) != 1:
        raise ObservationError("%s requires one path, got %d" % (description, len(candidates)))
    return candidates[0]


def pre_export_source(candidates, path_id=None):
    if path_id is not None:
        return unique_path(candidates, "path-id source association", path_id)
    best = [path for path in candidates if path.get("best") is True]
    if len(best) == 1:
        return best[0]
    if len(candidates) == 1:
        return candidates[0]
    raise ObservationError("pre-export source is ambiguous: %d candidates, %d best" % (
        len(candidates), len(best)))


def session_state(node, peer):
    neighbors = node.get("neighbors")
    if not isinstance(neighbors, list):
        raise ObservationError("neighbor view is not a list")
    matches = [item for item in neighbors if item.get("peer") == peer]
    if len(matches) != 1 or not isinstance(matches[0].get("session_state"), str):
        raise ObservationError("cannot determine session state for peer " + peer)
    return matches[0]["session_state"]
