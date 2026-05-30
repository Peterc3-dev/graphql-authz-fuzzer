"""Tests for pure schema-interpretation logic (no network).

These exercise resolve_type and the Schema methods that operate purely on
already-parsed introspection dicts. Nothing here touches the network — the
introspection HTTP path (Schema.from_endpoint) is deliberately not tested.
"""

from gql_authz_fuzzer.schema import Schema, resolve_type, SCALAR_DEFAULTS


def _schema(types, mutation_type_name="Mutation"):
    """Build a Schema from a minimal list of introspection type dicts."""
    return Schema(
        {
            "data": {
                "__schema": {
                    "types": types,
                    "mutationType": {"name": mutation_type_name},
                }
            }
        }
    )


# --- resolve_type ---------------------------------------------------------

def test_resolve_type_plain_scalar():
    name, kind, required, is_list = resolve_type({"kind": "SCALAR", "name": "String"})
    assert (name, kind, required, is_list) == ("String", "SCALAR", False, False)


def test_resolve_type_non_null():
    t = {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "Int"}}
    name, kind, required, is_list = resolve_type(t)
    assert name == "Int"
    assert required is True
    assert is_list is False


def test_resolve_type_non_null_list_of_non_null():
    # [String!]!  ->  NON_NULL( LIST( NON_NULL( String ) ) )
    t = {
        "kind": "NON_NULL",
        "ofType": {
            "kind": "LIST",
            "ofType": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "String"}},
        },
    }
    name, kind, required, is_list = resolve_type(t)
    assert name == "String"
    assert required is True
    assert is_list is True


def test_resolve_type_empty():
    assert resolve_type({}) == (None, None, False, False)


# --- Schema.get_required_fields ------------------------------------------

def test_get_required_fields_filters_optional():
    input_type = {
        "name": "ThingInput",
        "kind": "INPUT_OBJECT",
        "inputFields": [
            {"name": "required_str", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "String"}}},
            {"name": "optional_int", "type": {"kind": "SCALAR", "name": "Int"}},
        ],
    }
    s = _schema([input_type])
    req = s.get_required_fields(input_type)
    assert [f["name"] for f in req] == ["required_str"]
    assert req[0]["type_name"] == "String"


# --- Schema.generate_fake / _gen_single ----------------------------------

def test_generate_fake_scalar_default():
    s = _schema([])
    assert s.generate_fake("String", "SCALAR", False) == SCALAR_DEFAULTS["String"]


def test_generate_fake_list_wraps_value():
    s = _schema([])
    val = s.generate_fake("Int", "SCALAR", True)
    assert val == [SCALAR_DEFAULTS["Int"]]


def test_generate_fake_enum_uses_first_value():
    enum_type = {
        "name": "Color",
        "kind": "ENUM",
        "enumValues": [{"name": "RED"}, {"name": "GREEN"}],
    }
    s = _schema([enum_type])
    assert s.generate_fake("Color", "ENUM", False) == "RED"


def test_generate_fake_global_id_format():
    s = _schema([])
    # A custom scalar whose name ends in "ID" gets a formatted global id.
    val = s.generate_fake("ProjectID", "SCALAR", False, id_format="gid://x/{model}/1")
    assert val == "gid://x/Project/1"


def test_generate_fake_input_object_recurses_required_only():
    inner = {
        "name": "AddressInput",
        "kind": "INPUT_OBJECT",
        "inputFields": [
            {"name": "city", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "String"}}},
            {"name": "zip", "type": {"kind": "SCALAR", "name": "String"}},
        ],
    }
    s = _schema([inner])
    val = s.generate_fake("AddressInput", "INPUT_OBJECT", False)
    assert val == {"city": SCALAR_DEFAULTS["String"]}


def test_generate_fake_input_object_no_required_returns_empty():
    inner = {
        "name": "EmptyInput",
        "kind": "INPUT_OBJECT",
        "inputFields": [
            {"name": "opt", "type": {"kind": "SCALAR", "name": "String"}},
        ],
    }
    s = _schema([inner])
    assert s.generate_fake("EmptyInput", "INPUT_OBJECT", False) == {}


def test_generate_fake_unknown_object_returns_none():
    s = _schema([])
    # OBJECT kind that is not a scalar/enum/input cannot be synthesized.
    assert s.generate_fake("SomeOutputType", "OBJECT", False) is None


# --- Schema.build_mutation_probe -----------------------------------------

def test_build_mutation_probe_happy_path():
    input_type = {
        "name": "CreateThingInput",
        "kind": "INPUT_OBJECT",
        "inputFields": [
            {"name": "title", "type": {"kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "String"}}},
        ],
    }
    mutation = {
        "name": "createThing",
        "args": [
            {"name": "input", "type": {"kind": "NON_NULL", "ofType": {"kind": "INPUT_OBJECT", "name": "CreateThingInput"}}},
        ],
    }
    s = _schema([input_type])
    payload, skip = s.build_mutation_probe(mutation)
    assert skip is None
    assert payload["variables"]["input"] == {"title": SCALAR_DEFAULTS["String"]}
    assert payload["query"].startswith("mutation Probe($input: CreateThingInput!)")
    assert "createThing(input: $input)" in payload["query"]


def test_build_mutation_probe_no_input_arg_skipped():
    mutation = {"name": "noArgs", "args": []}
    s = _schema([])
    payload, skip = s.build_mutation_probe(mutation)
    assert payload is None
    assert skip == "no input argument"


def test_build_mutation_probe_missing_input_type_skipped():
    mutation = {
        "name": "brokenThing",
        "args": [
            {"name": "input", "type": {"kind": "NON_NULL", "ofType": {"kind": "INPUT_OBJECT", "name": "GhostInput"}}},
        ],
    }
    s = _schema([])  # GhostInput not present
    payload, skip = s.build_mutation_probe(mutation)
    assert payload is None
    assert "GhostInput" in skip


# --- Schema.stats / get_mutations / get_queries --------------------------

def test_stats_and_accessors():
    types = [
        {
            "name": "Mutation",
            "kind": "OBJECT",
            "fields": [{"name": "doThing", "args": []}],
        },
        {
            "name": "Query",
            "kind": "OBJECT",
            "fields": [{"name": "getThing", "args": []}, {"name": "listThings", "args": []}],
        },
        {"name": "Color", "kind": "ENUM", "enumValues": [{"name": "RED"}]},
    ]
    s = _schema(types)
    assert [m["name"] for m in s.get_mutations()] == ["doThing"]
    assert {q["name"] for q in s.get_queries()} == {"getThing", "listThings"}
    st = s.stats()
    assert st["mutations"] == 1
    assert st["queries"] == 2
    assert st["types"] == 3
    assert st["by_kind"]["OBJECT"] == 2
    assert st["by_kind"]["ENUM"] == 1
