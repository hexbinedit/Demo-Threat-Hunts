# Demo Threat Hunts

A structured collection of demonstration threat hunt packages organized by platform and environment. This repository is intended as a learning resource, reference library, and starting point for analysts building or refining threat hunting capabilities in their own environments.

---

## Purpose

Threat hunting is a proactive security discipline — the practice of iteratively searching through data to detect and isolate adversary activity that has evaded existing automated controls. Unlike alert-driven response, hunting starts with a hypothesis and uses targeted queries to either confirm or rule out that hypothesis across your telemetry.

This repository exists to:

- **Demonstrate** what a structured, documented threat hunt looks like end to end
- **Teach** the relationship between attacker technique, data source, and detection query
- **Provide examples** that analysts can adapt directly to their own SIEM or query environment
- **Bridge the gap** between high-level frameworks like MITRE ATT&CK and practical, runnable detection logic
- **Serve as a template** for teams looking to build their own internal hunt libraries

The hunts here are not production-ready detections — they are documented, annotated examples meant to be understood, evaluated, and tuned before deployment. Every query includes context explaining *why* it works, not just *what* it does.

---

## What is a Themed Threat Hunt?

A **themed hunt** is a collection of queries unified by a specific attacker objective or campaign behavior rather than a single isolated technique. Instead of hunting for one API call or one log event, a themed hunt follows the adversary's workflow across multiple techniques, data sources, and phases.

For example, a hunt themed around **cloud data exfiltration** doesn't just look for large file transfers — it also looks for the credential access, permission changes, staging behavior, and defense evasion that typically precede and surround the exfiltration event. This gives analysts a fuller picture and increases the likelihood of finding activity that a narrow detection would miss.

Each themed hunt in this repository is organized into a subdirectory with:

- A local `README.md` explaining scope, data sources, field mappings, and tuning guidance
- One or more `queries.md` files containing named, annotated hunt queries
- MITRE ATT&CK technique references for every query
- Implementations in multiple query languages where applicable

---

## Repository Structure

```
demo-threat-hunts/
├── README.md                  ← You are here
│
├── AWS/                       ← AWS cloud environment hunts
│   ├── cloudtrail/            ← Control plane exfiltration signals
│   ├── vpc_flow_logs/         ← Network-layer exfil signals (coming soon)
│   └── s3_access_logs/        ← Object-level S3 access patterns (coming soon)
│
└── [future subdirectories]    ← Additional platforms added over time
```

Subdirectories will be added as new themed hunts are developed. Each top-level folder represents a platform or environment (e.g., `AWS`, `Azure`, `GCP`, `Windows`, `Linux`). Within each platform folder, hunts are organized by theme.

---

## Query Languages

Queries in this repository are written in one or more of the following languages depending on the hunt:

| Language | Platform |
|---|---|
| **Splunk SPL** | Splunk Enterprise / Splunk Cloud |
| **OpenSearch DSL** | OpenSearch / Amazon OpenSearch Service / Elasticsearch |
| **KQL** | Microsoft Sentinel / Defender for Endpoint |
| **SQL / Athena** | AWS Athena, CloudTrail Lake |

Each query file clearly labels which language is being used and notes any platform-specific assumptions.

---

## How to Use This Repository

**For learning:** Read the `README.md` in any hunt subdirectory first. It explains the attacker behavior being hunted, why the data source is relevant, and what fields matter. Then read through the queries with that context in mind before running anything.

**For adapting to your environment:** Treat every query as a starting point. Field names, index names, sourcetypes, and thresholds will need to be adjusted to match your specific data pipeline and environment. Analyst notes within each query explain what to tune and why.

**For building your own hunts:** Use the structure here as a template. Each hunt follows the same pattern: hypothesis → MITRE mapping → data source assumptions → field reference → queries with analyst notes. Consistent documentation makes hunts reproducible and transferable across teams.

**For training:** Walk through a themed hunt end to end as a tabletop exercise. Use the MITRE technique IDs to cross-reference with ATT&CK Navigator. Discuss as a team which queries would fire in your environment and which wouldn't — and why.

---

## A Note on Thresholds and Baselines

Many queries in this repository use numeric thresholds (e.g., "more than 5 unique secrets accessed in one hour"). These values are illustrative — they are reasonable starting points but are not calibrated to any specific environment.

Before using any query in a production or operational context, you should:

1. Run the query in a read-only, non-alerting mode first
2. Review the volume and nature of results against your environment's normal activity
3. Establish a baseline over at least 14–30 days before setting alert thresholds
4. Document your tuning decisions and the rationale for your chosen thresholds

A query that fires 10,000 times a day is not a hunt — it's noise. A well-tuned hunt query should produce a small, reviewable result set that warrants analyst attention.

---

## MITRE ATT&CK

All hunts in this repository map to the [MITRE ATT&CK framework](https://attack.mitre.org/). Technique IDs are referenced at the individual query level. Where relevant, hunt themes map to a chain of tactics representing an adversary workflow rather than a single isolated technique.

---

## Contributing

This is a demonstration repository. If you fork it and build your own hunt library from it, consider following the same documentation conventions — hypothesis, MITRE mapping, data source assumptions, analyst notes — to keep your hunts readable and maintainable over time.

---

## Disclaimer

The queries and content in this repository are provided for **educational and demonstration purposes only**. They are not guaranteed to detect all instances of the described techniques and should not be treated as a complete or production-ready detection strategy. Always validate queries against your own environment before operational use.
