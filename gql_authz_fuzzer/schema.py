"""Schema introspection and input generation."""

import json
import urllib.request
import urllib.error

INTROSPECTION_QUERY = """
{
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      name
      kind
      description
      enumValues { name }
      inputFields {
        name
        type {
          name kind
          ofType {
            name kind
            ofType {
              name kind
              ofType { name kind }
            }
          }
        }
      }
      fields {
        name
        description
        args {
          name
          type {
            name kind
            ofType {
              name kind
              ofType {
                name kind
                ofType { name kind }
              }
            }
          }
        }
      }
    }
  }
}
"""

# Default fake values for common scalar types
SCALAR_DEFAULTS = {
    "String": "gql-authz-fuzzer-probe",
    "ID": "gql-authz-fuzzer-probe-id",
    "Int": 1,
    "Float": 1.0,
    "Boolean": False,
    "Date": "2099-01-01",
    "Time": "2099-01-01T00:00:00Z",
    "DateTime": "2099-01-01T00:00:00Z",
    "JSON": "{}",
    "JSONObject": "{}",
    "JsonString": "{}",
    "BigInt": "1",
    "Upload": None,
    "URI": "https://example.com/probe",
    "URL": "https://example.com/probe",
    "UUID": "00000000-0000-0000-0000-000000000000",
}


def resolve_type(t):
    """Unwrap NON_NULL and LIST wrappers. Returns (name, kind, required, is_list)."""
    required = False
    is_list = False
    while t:
        kind = t.get("kind")
        if kind == "NON_NULL":
            required = True
            t = t.get("ofType") or {}
        elif kind == "LIST":
            is_list = True
            t = t.get("ofType") or {}
        else:
            return t.get("name"), kind, required, is_list
    return None, None, False, False


class Schema:
    """Loads and interprets a GraphQL schema for probe generation."""

    def __init__(self, schema_data):
        self.types = {t["name"]: t for t in schema_data["data"]["__schema"]["types"]}
        self.enum_values = {}
        self._load_enums()

        mt = schema_data["data"]["__schema"].get("mutationType")
        self.mutation_type_name = mt["name"] if mt else "Mutation"

    @classmethod
    def from_endpoint(cls, endpoint, headers=None, timeout=30):
        """Download schema via introspection query."""
        payload = json.dumps({"query": INTROSPECTION_QUERY}).encode()
        req = urllib.request.Request(
            endpoint,
            data=payload,
            headers={"Content-Type": "application/json", **(headers or {})},
            method="POST",
        )
        resp = urllib.request.urlopen(req, timeout=timeout)
        data = json.loads(resp.read().decode())
        if "errors" in data and not data.get("data"):
            raise RuntimeError(f"Introspection failed: {data['errors']}")
        return cls(data), data

    @classmethod
    def from_file(cls, path):
        """Load schema from a previously saved JSON file."""
        with open(path) as f:
            data = json.load(f)
        return cls(data)

    def _load_enums(self):
        for t in self.types.values():
            if t["kind"] == "ENUM" and t.get("enumValues"):
                self.enum_values[t["name"]] = t["enumValues"][0]["name"]

    def get_mutations(self):
        mt = self.types.get(self.mutation_type_name, {})
        return mt.get("fields") or []

    def get_queries(self):
        qt = self.types.get("Query", {})
        return qt.get("fields") or []

    def get_required_fields(self, input_type):
        fields = input_type.get("inputFields") or input_type.get("fields") or []
        result = []
        for f in fields:
            name, kind, required, is_list = resolve_type(f["type"])
            if required:
                result.append({
                    "name": f["name"],
                    "type_name": name,
                    "kind": kind,
                    "is_list": is_list,
                })
        return result

    def generate_fake(self, type_name, kind, is_list, id_format="gid://object/{model}/999999999"):
        """Generate a fake value that passes schema validation."""
        val = self._gen_single(type_name, kind, id_format)
        if val is None:
            return None
        return [val] if is_list else val

    def _gen_single(self, type_name, kind, id_format):
        # Scalar
        if type_name in SCALAR_DEFAULTS:
            return SCALAR_DEFAULTS[type_name]

        # Enum — use first value
        if type_name in self.enum_values:
            return self.enum_values[type_name]
        if kind == "ENUM":
            t = self.types.get(type_name, {})
            vals = t.get("enumValues") or []
            if vals:
                self.enum_values[type_name] = vals[0]["name"]
                return vals[0]["name"]

        # ID types — generate a fake global ID
        if type_name and type_name.endswith("ID"):
            model = type_name[:-2]
            return id_format.format(model=model)

        # Unknown scalar
        if kind == "SCALAR":
            return "gql-authz-fuzzer-probe"

        # INPUT_OBJECT — recurse into required fields
        if kind == "INPUT_OBJECT":
            it = self.types.get(type_name)
            if it:
                required = self.get_required_fields(it)
                if not required:
                    return {}
                obj = {}
                for f in required:
                    v = self.generate_fake(f["type_name"], f["kind"], f["is_list"], id_format)
                    if v is not None:
                        obj[f["name"]] = v
                return obj if obj else None

        return None

    def build_mutation_probe(self, mutation_field, id_format="gid://object/{model}/999999999"):
        """Build a probe payload for a single mutation. Returns (payload_dict, skip_reason)."""
        name = mutation_field["name"]

        # Find input arg
        input_arg = None
        for a in mutation_field.get("args", []):
            if a["name"] == "input":
                input_arg = a
                break

        if not input_arg:
            return None, "no input argument"

        input_type_name, _, _, _ = resolve_type(input_arg["type"])
        input_type = self.types.get(input_type_name)
        if not input_type:
            return None, f"input type {input_type_name} not found in schema"

        required = self.get_required_fields(input_type)
        input_obj = {}
        for f in required:
            val = self.generate_fake(f["type_name"], f["kind"], f["is_list"], id_format)
            if val is None:
                return None, f"cannot generate value for '{f['name']}' ({f['type_name']}, {f['kind']})"
            input_obj[f["name"]] = val

        query = f"mutation Probe($input: {input_type_name}!) {{ {name}(input: $input) {{ errors }} }}"
        return {"query": query, "variables": {"input": input_obj}}, None

    def stats(self):
        """Return summary statistics."""
        from collections import Counter
        kinds = Counter(t["kind"] for t in self.types.values())
        mutations = self.get_mutations()
        queries = self.get_queries()
        return {
            "types": len(self.types),
            "mutations": len(mutations),
            "queries": len(queries),
            "by_kind": dict(kinds),
        }
