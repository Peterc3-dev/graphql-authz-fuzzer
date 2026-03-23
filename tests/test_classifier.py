"""Tests for the response classifier."""

import json
from gql_authz_fuzzer.classifier import classify


def test_scope_blocked():
    body = json.dumps({"errors": [{"message": "Token does not have the required scope"}]})
    c = classify(body)
    assert c.label == "SCOPE_BLOCKED"
    assert c.resolver_reached is False


def test_schema_error():
    body = json.dumps({"errors": [
        {"message": "Argument 'name' required", "extensions": {"code": "missingRequiredInputObjectAttribute"}}
    ]})
    c = classify(body)
    assert c.label == "SCHEMA_ERROR"
    assert c.resolver_reached is False


def test_role_blocked():
    body = json.dumps({"errors": [{"message": "You don't have permission to perform this action"}]})
    c = classify(body)
    assert c.label == "ROLE_BLOCKED"
    assert c.resolver_reached is True


def test_resource_error():
    body = json.dumps({"errors": [{"message": "Project not found"}]})
    c = classify(body)
    assert c.label == "RESOURCE_ERROR"
    assert c.resolver_reached is True


def test_success():
    body = json.dumps({"data": {"someMutation": {"errors": []}}})
    c = classify(body)
    assert c.label == "SUCCESS"
    assert c.resolver_reached is True


def test_business_error():
    body = json.dumps({"data": {"someMutation": {"errors": ["Invalid activation code"]}}})
    c = classify(body)
    assert c.label == "BUSINESS_ERROR"
    assert c.resolver_reached is True


def test_ambiguous_phrase():
    body = json.dumps({"errors": [{"message": "Resource does not exist or you lack permission"}]})
    c = classify(body, ambiguous_phrases=["resource does not exist or you lack permission"])
    assert c.label == "RESOLVER_DENIED"
    assert c.resolver_reached is True


def test_null_response():
    body = json.dumps({"data": {"someMutation": None}})
    c = classify(body)
    assert c.label == "NULL_RESPONSE"
    assert c.resolver_reached is False


def test_parse_error():
    c = classify("not json at all")
    assert c.label == "PARSE_ERROR"
    assert c.resolver_reached is False


def test_http_error():
    c = classify("Forbidden", http_status=403)
    assert c.label == "HTTP_ERROR"
    assert c.resolver_reached is False
