# gql-authz-fuzz

Automated GraphQL mutation authorization fuzzer. Tests whether a restricted token (e.g., read-only) can reach write mutation resolvers.

**Zero dependencies.** Python 3.8+ stdlib only.

## What It Does

1. Downloads the full GraphQL schema via introspection
2. Auto-generates valid-shaped inputs for every mutation using fake IDs, enum values, and bogus strings
3. Sends each mutation with your token and classifies the response
4. Reports which mutations enforced scope vs which reached the resolver

The key insight: if a read-only token gets a "resource not found" or "permission denied" error instead of a "scope insufficient" error, the resolver *ran* — meaning scope enforcement is missing at the GraphQL layer.

## Install

```bash
pip install -e .
# or just run directly:
python -m gql_authz_fuzzer https://target.com/graphql --token <token>
```

## Quick Start

```bash
# Basic usage — introspect and test all mutations
gql-authz-fuzz https://target.com/api/graphql --token <read_only_token>

# Save schema only (recon phase)
gql-authz-fuzz https://target.com/api/graphql --schema-only -o ./recon

# Use saved schema + custom rate limit
gql-authz-fuzz https://target.com/api/graphql \
  --schema ./recon/schema.json \
  --token <token> \
  --delay 1.0

# Resume interrupted scan
gql-authz-fuzz https://target.com/api/graphql --token <token> --resume

# GitLab-specific (with ambiguous error pattern)
gql-authz-fuzz https://gitlab.com/api/graphql \
  --token glpat-xxxxx \
  --id-format "gid://gitlab/{model}/999999999" \
  --ambiguous "the resource that you are attempting to access does not exist or you don't have permission"
```

## How It Works

### Phase 1: Schema Analysis

The tool introspects the target's GraphQL schema to discover all mutations and their input types. For each mutation, it extracts the required fields from the `input` argument's INPUT_OBJECT type.

### Phase 2: Input Generation

For each required field, the tool generates a fake value based on the field's type:

| Type Kind | Strategy | Example |
|-----------|----------|---------|
| SCALAR (String) | Marker string | `"gql-authz-fuzzer-probe"` |
| SCALAR (Int) | Safe integer | `1` |
| SCALAR (Boolean) | False | `false` |
| ENUM | First enum value | `"GUEST"`, `"LOW"`, etc. |
| ID types | Fake global ID | `gid://object/User/999999999` |
| INPUT_OBJECT | Recurse into required fields | `{"name": "probe", ...}` |

**These inputs are intentionally harmless.** Fake IDs point at nonexistent resources. Even if authorization passes, the mutation fails because the target resource doesn't exist.

### Phase 3: Classification

Each response is classified into one of these categories:

| Classification | Resolver Reached? | Meaning |
|---------------|-------------------|---------|
| `SCOPE_BLOCKED` | No | Token scope was explicitly rejected |
| `SCHEMA_ERROR` | No | Request failed at schema validation (pre-resolver) |
| `RESOLVER_DENIED` | Yes | Server-specific ambiguous auth error |
| `ROLE_BLOCKED` | Yes | Explicit permission/role denial |
| `RESOURCE_ERROR` | Yes | Auth passed, resource not found |
| `BUSINESS_ERROR` | Yes | Auth passed, business logic error |
| `SUCCESS` | **YES** | **Mutation executed — critical finding** |

The key distinction: `SCOPE_BLOCKED` means the API correctly enforced token scope. Everything else marked "Resolver Reached: Yes" means scope was **not** enforced — the request made it past the auth layer to the mutation resolver.

## Output

Results are saved to the output directory (default `./gql-authz-results/`):

```
gql-authz-results/
├── schema.json          # Full introspection dump
├── report.md            # Human-readable results with tables
├── results.json         # Machine-readable (no response bodies)
├── results-full.json    # Full results with raw response bodies
├── skipped.json         # Mutations that couldn't be probed
└── checkpoint.json      # Resume checkpoint
```

## CLI Options

```
positional arguments:
  endpoint              GraphQL endpoint URL

options:
  --token, -t           Bearer token for authentication
  --header, -H          Additional HTTP header ('Name: Value'). Repeatable.
  --schema, -s          Path to saved schema JSON (skips introspection)
  --output, -o          Output directory (default: ./gql-authz-results)
  --delay, -d           Delay between requests in seconds (default: 0.5)
  --resume              Resume from checkpoint
  --id-format           Format for fake global IDs (default: gid://object/{model}/999999999)
  --ambiguous           Server-specific ambiguous error phrase. Repeatable.
  --schema-only         Download schema only, don't probe
  --stats               Print schema stats and exit
  --quiet, -q           Suppress per-probe output
```

## Use Cases

### Bug Bounty Recon
Download the schema from a target, analyze mutation count and types, then test scope enforcement with a restricted token.

### CI/CD Security Gate
Run against your own API in CI with a `read_only` scoped token. Any `SUCCESS` result is a failing test — a read-only token should never execute a write mutation.

### Penetration Testing
Map the full mutation surface of a GraphQL API and identify which mutations have weak or missing authorization checks.

## Methodology

This tool implements a technique for testing **token scope enforcement** at the GraphQL layer. The premise:

1. GraphQL APIs often use token scopes (e.g., `read_api`, `api`, `admin`) to control access
2. Scope enforcement should happen *before* the mutation resolver runs
3. If a restricted token reaches the resolver, scope enforcement is missing — even if the resolver denies the request on other grounds (role, ownership, etc.)

**Why this matters:** Missing scope enforcement is a defense-in-depth gap. If any resolver has a permissive authorization check (or a bug), restricted tokens can execute write operations they shouldn't.

Real-world example: [CVE-2025-11340](https://zeropath.com/blog/cve-2025-11340-gitlab-graphql-authorization-brief) — GitLab `read_api` tokens could invoke write mutations on vulnerability records because scope was not enforced at the GraphQL layer.

## Responsible Use

This tool is designed for authorized security testing only. Use it on:
- Your own applications
- Applications you have written authorization to test
- Bug bounty programs that include the GraphQL API in scope

The tool generates intentionally harmless inputs (fake IDs, nonexistent resources). It does not extract data, modify state, or exploit vulnerabilities — it only identifies where scope enforcement is missing.

## License

MIT
