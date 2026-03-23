"""Probe runner — sends mutations and collects results."""

import json
import os
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime, timezone
from collections import Counter

from .schema import Schema
from .classifier import classify


def send_probe(endpoint, payload, headers, timeout=30):
    """Send a single GraphQL probe. Returns (http_status, body, elapsed_ms)."""
    data = json.dumps(payload).encode()
    req = urllib.request.Request(
        endpoint,
        data=data,
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    start = time.monotonic()
    try:
        resp = urllib.request.urlopen(req, timeout=timeout)
        status = resp.status
        body = resp.read().decode()
    except urllib.error.HTTPError as e:
        status = e.code
        body = e.read().decode() if e.fp else ""
    except Exception as e:
        status = 0
        body = str(e)
    elapsed = (time.monotonic() - start) * 1000
    return status, body, round(elapsed)


def run_probes(
    endpoint,
    token=None,
    headers=None,
    schema=None,
    schema_file=None,
    output_dir=None,
    delay=0.5,
    resume=False,
    id_format="gid://object/{model}/999999999",
    ambiguous_phrases=None,
    quiet=False,
):
    """
    Run authorization probes against all mutations.

    Args:
        endpoint: GraphQL endpoint URL
        token: Bearer token (optional)
        headers: Additional HTTP headers dict
        schema: Pre-loaded Schema object (or introspects from endpoint)
        schema_file: Path to saved schema JSON (alternative to introspection)
        output_dir: Directory to save results (optional)
        delay: Seconds between requests (default 0.5 = 2 req/sec)
        resume: Resume from checkpoint if available
        id_format: Format string for fake global IDs. Use {model} placeholder.
        ambiguous_phrases: List of server-specific ambiguous auth error phrases
        quiet: Suppress per-probe output

    Returns:
        dict with 'results', 'skipped', 'stats', 'timestamp'
    """
    # Build headers
    req_headers = dict(headers or {})
    if token:
        req_headers["Authorization"] = f"Bearer {token}"

    # Load or fetch schema
    if schema is None:
        if schema_file:
            schema = Schema.from_file(schema_file)
        else:
            if not quiet:
                print(f"Fetching schema via introspection from {endpoint}...")
            schema, raw_schema = Schema.from_endpoint(endpoint, req_headers)
            if output_dir:
                os.makedirs(output_dir, exist_ok=True)
                with open(os.path.join(output_dir, "schema.json"), "w") as f:
                    json.dump(raw_schema, f)

    mutations = schema.get_mutations()
    schema_stats = schema.stats()

    # Build probes
    probes = []
    skipped = []
    for m in sorted(mutations, key=lambda x: x["name"]):
        payload, reason = schema.build_mutation_probe(m, id_format=id_format)
        if payload:
            probes.append({"name": m["name"], "payload": payload})
        else:
            skipped.append({"name": m["name"], "reason": reason})

    # Resume support
    completed = {}
    checkpoint_file = os.path.join(output_dir, "checkpoint.json") if output_dir else None
    if resume and checkpoint_file and os.path.exists(checkpoint_file):
        with open(checkpoint_file) as f:
            completed = {r["name"]: r for r in json.load(f).get("results", [])}

    ts = datetime.now(timezone.utc).isoformat()

    if not quiet:
        print(f"GraphQL Authorization Fuzzer")
        print(f"{'=' * 50}")
        print(f"Endpoint:  {endpoint}")
        print(f"Auth:      {'Bearer token' if token else 'None'}")
        print(f"Schema:    {schema_stats['mutations']} mutations, {schema_stats['queries']} queries, {schema_stats['types']} types")
        print(f"Probes:    {len(probes)} built, {len(skipped)} skipped")
        print(f"Remaining: {len(probes) - len(completed)}")
        print(f"Rate:      {1/delay:.1f} req/sec")
        eta = (len(probes) - len(completed)) * (delay + 0.2) / 60
        print(f"Est. time: {eta:.1f} minutes")
        print()

    if output_dir:
        os.makedirs(output_dir, exist_ok=True)
        with open(os.path.join(output_dir, "skipped.json"), "w") as f:
            json.dump(skipped, f, indent=2)

    results = list(completed.values())
    done = 0
    total_to_do = len(probes) - len(completed)

    for probe in probes:
        if probe["name"] in completed:
            continue

        done += 1
        status, body, elapsed = send_probe(endpoint, probe["payload"], req_headers)
        cl = classify(body, status, elapsed, ambiguous_phrases=ambiguous_phrases)

        result = {
            "name": probe["name"],
            "http_status": status,
            "classification": cl.label,
            "resolver_reached": cl.resolver_reached,
            "elapsed_ms": elapsed,
            "raw_body": body,
        }
        results.append(result)

        if not quiet:
            pct = (len(completed) + done) * 100 // len(probes)
            tag = "FINDING" if cl.resolver_reached else "------"
            print(
                f"[{len(completed)+done:3d}/{len(probes)}] {pct:3d}% "
                f"{tag:7s} | {probe['name']:<55s} | "
                f"HTTP {status} | {cl.label:<16s} | {elapsed}ms"
            )

        # Checkpoint every 50
        if output_dir and done % 50 == 0:
            _checkpoint(checkpoint_file, results, ts)

        time.sleep(delay)

    if output_dir:
        _checkpoint(checkpoint_file, results, ts)

    return {
        "results": results,
        "skipped": skipped,
        "stats": schema_stats,
        "timestamp": ts,
        "endpoint": endpoint,
    }


def _checkpoint(path, results, ts):
    if path:
        with open(path, "w") as f:
            json.dump({"timestamp": ts, "results": results}, f)


def write_report(run_data, output_dir):
    """Generate markdown and JSON reports from run data."""
    results = run_data["results"]
    skipped = run_data["skipped"]
    ts = run_data["timestamp"]
    endpoint = run_data["endpoint"]
    stats = run_data["stats"]

    counts = Counter(r["classification"] for r in results)
    findings = [r for r in results if r["resolver_reached"]]
    successes = [r for r in results if r["classification"] == "SUCCESS"]

    lines = [
        "# GraphQL Authorization Fuzzer — Results\n",
        f"**Date:** {ts}",
        f"**Endpoint:** {endpoint}",
        f"**Schema:** {stats['mutations']} mutations, {stats['queries']} queries, {stats['types']} types",
        f"**Probes sent:** {len(results)}",
        f"**Skipped:** {len(skipped)}",
        "",
        "## Summary\n",
        "| Classification | Count | Resolver Reached? |",
        "|---------------|-------|-------------------|",
    ]

    for label in ["SUCCESS", "BUSINESS_ERROR", "RESOURCE_ERROR", "RESOLVER_DENIED",
                   "ROLE_BLOCKED", "SCOPE_BLOCKED", "SCHEMA_ERROR", "NULL_RESPONSE",
                   "OTHER_GQL_ERROR", "HTTP_ERROR", "PARSE_ERROR", "UNKNOWN"]:
        c = counts.get(label, 0)
        if c:
            reached = "YES" if label in ("SUCCESS", "BUSINESS_ERROR", "RESOURCE_ERROR",
                                         "RESOLVER_DENIED", "ROLE_BLOCKED") else "No"
            lines.append(f"| {label} | {c} | {reached} |")

    lines.append(f"| **Total** | **{len(results)}** | |")
    lines.append(f"\n**Resolver reached:** {len(findings)}/{len(results)} ({100*len(findings)//max(len(results),1)}%)")

    if successes:
        lines.append(f"\n## CRITICAL — {len(successes)} Mutations Executed\n")
        for r in successes:
            lines.append(f"### `{r['name']}`")
            lines.append(f"```json\n{r['raw_body'][:2000]}\n```\n")

    if findings:
        lines.append(f"\n## All Resolver-Reached Mutations ({len(findings)})\n")
        lines.append("| Mutation | Classification | HTTP | Time |")
        lines.append("|---------|---------------|------|------|")
        for r in sorted(findings, key=lambda x: x["name"]):
            lines.append(f"| `{r['name']}` | {r['classification']} | {r['http_status']} | {r['elapsed_ms']}ms |")

    lines.append(f"\n## Timing (top 20 slowest)\n")
    lines.append("| Mutation | Time | Classification |")
    lines.append("|---------|------|---------------|")
    for r in sorted(results, key=lambda x: -x["elapsed_ms"])[:20]:
        lines.append(f"| `{r['name']}` | {r['elapsed_ms']}ms | {r['classification']} |")

    if skipped:
        lines.append(f"\n## Skipped ({len(skipped)})\n")
        for s in sorted(skipped, key=lambda x: x["name"])[:50]:
            lines.append(f"- `{s['name']}`: {s['reason']}")
        if len(skipped) > 50:
            lines.append(f"- ... and {len(skipped)-50} more (see skipped.json)")

    os.makedirs(output_dir, exist_ok=True)
    report_path = os.path.join(output_dir, "report.md")
    with open(report_path, "w") as f:
        f.write("\n".join(lines))

    # Save raw JSON (without raw_body to save space)
    raw_path = os.path.join(output_dir, "results.json")
    slim = [{k: v for k, v in r.items() if k != "raw_body"} for r in results]
    with open(raw_path, "w") as f:
        json.dump({"timestamp": ts, "endpoint": endpoint, "results": slim}, f, indent=2)

    # Save full results with bodies
    full_path = os.path.join(output_dir, "results-full.json")
    with open(full_path, "w") as f:
        json.dump(results, f)

    return report_path
