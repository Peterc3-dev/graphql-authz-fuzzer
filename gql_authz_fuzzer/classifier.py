"""Response classification for authorization testing."""

import json

# Patterns that indicate token scope was enforced
SCOPE_PHRASES = [
    "insufficient_scope",
    "does not have the required scope",
    "requires api scope",
    "write access is required",
    "is not allowed for this token",
    "token does not have the required scope",
    "insufficient permissions",
]

# GraphQL schema-level validation codes (pre-resolver)
SCHEMA_CODES = [
    "missingrequiredinputobjectattribute",
    "argumentliteralsincorrecttype",
    "variableinvalidtype",
    "undefinedfield",
    "inputobjectoneoff",
]

# Patterns that indicate resolver ran but denied on role/permission
ROLE_PHRASES = [
    "you don't have permission",
    "not authorized",
    "unauthorized",
    "forbidden",
    "must be an admin",
    "access denied",
    "you are not allowed",
    "doesn't have permission",
    "only available to",
    "you cannot perform",
    "you must be",
]

# Patterns indicating resource was looked up but not found (resolver ran, auth OK)
RESOURCE_PHRASES = [
    "not found",
    "doesn't exist",
    "does not exist",
    "could not find",
    "couldn't find",
    "was not found",
]


class Classification:
    """Result of classifying a mutation probe response."""

    __slots__ = ("label", "resolver_reached", "detail", "http_status", "elapsed_ms")

    def __init__(self, label, resolver_reached, detail=None, http_status=0, elapsed_ms=0):
        self.label = label
        self.resolver_reached = resolver_reached
        self.detail = detail
        self.http_status = http_status
        self.elapsed_ms = elapsed_ms

    def to_dict(self):
        return {
            "label": self.label,
            "resolver_reached": self.resolver_reached,
            "http_status": self.http_status,
            "elapsed_ms": self.elapsed_ms,
        }


def classify(body_str, http_status=200, elapsed_ms=0, ambiguous_phrases=None):
    """
    Classify a GraphQL mutation response.

    Returns a Classification with one of these labels:
    - SCOPE_BLOCKED: token scope was explicitly rejected
    - SCHEMA_ERROR: request failed at schema validation (pre-resolver)
    - RESOLVER_DENIED: resolver ran, returned ambiguous auth/not-found error
    - ROLE_BLOCKED: resolver ran, explicit permission/role denial
    - RESOURCE_ERROR: resolver ran, auth passed, resource not found
    - BUSINESS_ERROR: resolver ran, auth passed, business logic error
    - SUCCESS: mutation executed successfully (critical finding)
    - NULL_RESPONSE: mutation returned null data with no errors
    - PARSE_ERROR: response was not valid JSON
    - OTHER_GQL_ERROR: unclassified GraphQL error
    - UNKNOWN: could not classify
    - HTTP_ERROR: non-200 HTTP status with no parseable GraphQL response
    """
    try:
        data = json.loads(body_str)
    except (json.JSONDecodeError, TypeError):
        if http_status >= 400:
            return Classification("HTTP_ERROR", False, body_str[:500], http_status, elapsed_ms)
        return Classification("PARSE_ERROR", False, body_str[:500], http_status, elapsed_ms)

    gql_errors = data.get("errors", [])
    mutation_data = data.get("data", {})

    all_msgs = [e.get("message", "") for e in gql_errors]
    all_codes = [str(e.get("extensions", {}).get("code", "")) for e in gql_errors]
    msgs_lower = " ".join(all_msgs).lower()
    codes_lower = " ".join(str(c) for c in all_codes).lower()

    def make(label, reached, detail=None):
        return Classification(label, reached, detail or gql_errors, http_status, elapsed_ms)

    # 1. Scope enforcement
    for p in SCOPE_PHRASES:
        if p in msgs_lower or p in codes_lower:
            return make("SCOPE_BLOCKED", False)

    # 2. Schema validation (pre-resolver)
    for c in SCHEMA_CODES:
        if c in codes_lower:
            return make("SCHEMA_ERROR", False)

    # 3. Ambiguous error patterns (server-specific, configurable)
    if ambiguous_phrases:
        for p in ambiguous_phrases:
            if p.lower() in msgs_lower:
                return make("RESOLVER_DENIED", True)

    # 4. Role/permission block
    for p in ROLE_PHRASES:
        if p in msgs_lower:
            return make("ROLE_BLOCKED", True)

    # 5. Resource not found
    for p in RESOURCE_PHRASES:
        if p in msgs_lower:
            return make("RESOURCE_ERROR", True)

    # 6. Check mutation-level response (inside data.<mutationName>)
    if mutation_data:
        for key, val in mutation_data.items():
            if val is None:
                if not gql_errors:
                    return make("NULL_RESPONSE", False)
                continue
            if isinstance(val, dict):
                inner_errors = val.get("errors", [])
                if inner_errors:
                    inner_lower = " ".join(str(e) for e in inner_errors).lower()
                    for p in SCOPE_PHRASES:
                        if p in inner_lower:
                            return make("SCOPE_BLOCKED", False, inner_errors)
                    for p in ROLE_PHRASES:
                        if p in inner_lower:
                            return make("ROLE_BLOCKED", True, inner_errors)
                    return make("BUSINESS_ERROR", True, inner_errors)
                else:
                    return make("SUCCESS", True, val)

    if gql_errors:
        return make("OTHER_GQL_ERROR", False)

    return make("UNKNOWN", False, data)
