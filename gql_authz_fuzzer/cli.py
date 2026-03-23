"""Command-line interface."""

import argparse
import os
import sys

from . import __version__
from .schema import Schema
from .runner import run_probes, write_report


def main():
    parser = argparse.ArgumentParser(
        prog="gql-authz-fuzz",
        description="GraphQL Authorization Fuzzer — test mutation scope enforcement",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Test with a read-only token against a GraphQL endpoint
  gql-authz-fuzz https://target.com/api/graphql --token <read_only_token>

  # Use a saved schema file instead of introspecting
  gql-authz-fuzz https://target.com/graphql --schema schema.json --token <token>

  # Custom ID format for non-GitLab APIs
  gql-authz-fuzz https://api.example.com/graphql --id-format "{model}:999999999"

  # Resume an interrupted scan
  gql-authz-fuzz https://target.com/graphql --token <token> --resume

  # Add server-specific ambiguous error phrase
  gql-authz-fuzz https://gitlab.com/api/graphql --token <token> \\
    --ambiguous "the resource that you are attempting to access does not exist or you don't have permission"
        """,
    )

    parser.add_argument("endpoint", help="GraphQL endpoint URL")
    parser.add_argument("--token", "-t", help="Bearer token for authentication")
    parser.add_argument("--header", "-H", action="append", default=[],
                        help="Additional HTTP header (format: 'Name: Value'). Repeatable.")
    parser.add_argument("--schema", "-s", help="Path to saved schema JSON file (skips introspection)")
    parser.add_argument("--output", "-o", default="./gql-authz-results",
                        help="Output directory (default: ./gql-authz-results)")
    parser.add_argument("--delay", "-d", type=float, default=0.5,
                        help="Delay between requests in seconds (default: 0.5 = 2 req/sec)")
    parser.add_argument("--resume", action="store_true",
                        help="Resume from checkpoint if available")
    parser.add_argument("--id-format", default="gid://object/{model}/999999999",
                        help="Format string for fake global IDs. Use {model} as placeholder. "
                             "(default: gid://object/{model}/999999999)")
    parser.add_argument("--ambiguous", action="append", default=[],
                        help="Server-specific ambiguous error phrase to classify as RESOLVER_DENIED. Repeatable.")
    parser.add_argument("--schema-only", action="store_true",
                        help="Only download and save the schema, don't run probes")
    parser.add_argument("--stats", action="store_true",
                        help="Print schema statistics and exit")
    parser.add_argument("--quiet", "-q", action="store_true",
                        help="Suppress per-probe output")
    parser.add_argument("--version", "-V", action="version", version=f"%(prog)s {__version__}")

    args = parser.parse_args()

    # Parse custom headers
    headers = {}
    for h in args.header:
        if ":" in h:
            key, val = h.split(":", 1)
            headers[key.strip()] = val.strip()
        else:
            print(f"Invalid header format: {h} (expected 'Name: Value')", file=sys.stderr)
            sys.exit(1)

    # Load or fetch schema
    if args.schema:
        schema = Schema.from_file(args.schema)
    else:
        auth_headers = dict(headers)
        if args.token:
            auth_headers["Authorization"] = f"Bearer {args.token}"
        print(f"Introspecting {args.endpoint}...")
        try:
            schema, raw = Schema.from_endpoint(args.endpoint, auth_headers)
        except Exception as e:
            print(f"Introspection failed: {e}", file=sys.stderr)
            sys.exit(1)
        os.makedirs(args.output, exist_ok=True)
        schema_path = os.path.join(args.output, "schema.json")
        import json
        with open(schema_path, "w") as f:
            json.dump(raw, f)
        print(f"Schema saved to {schema_path}")

    st = schema.stats()
    print(f"Schema: {st['mutations']} mutations, {st['queries']} queries, {st['types']} types")

    if args.stats or args.schema_only:
        return

    # Run probes
    run_data = run_probes(
        endpoint=args.endpoint,
        token=args.token,
        headers=headers,
        schema=schema,
        output_dir=args.output,
        delay=args.delay,
        resume=args.resume,
        id_format=args.id_format,
        ambiguous_phrases=args.ambiguous or None,
        quiet=args.quiet,
    )

    # Write report
    report_path = write_report(run_data, args.output)
    results = run_data["results"]
    findings = [r for r in results if r["resolver_reached"]]
    successes = [r for r in results if r["classification"] == "SUCCESS"]

    print(f"\nReport: {report_path}")
    print(f"{'=' * 50}")
    print(f"  Mutations tested: {len(results)}")
    print(f"  Resolver reached: {len(findings)} ({100*len(findings)//max(len(results),1)}%)")
    print(f"  SCOPE_BLOCKED:    {sum(1 for r in results if r['classification']=='SCOPE_BLOCKED')}")
    print(f"  SUCCESS:          {len(successes)}")
    if successes:
        print(f"\n  CRITICAL: {len(successes)} mutations EXECUTED with provided token!")
        for s in successes:
            print(f"    - {s['name']}")
    print(f"{'=' * 50}")


if __name__ == "__main__":
    main()
