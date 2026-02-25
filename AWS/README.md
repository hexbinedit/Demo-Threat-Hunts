# CloudTrail — Exfiltration Threat Hunt

## Overview

This section covers threat hunt queries targeting AWS CloudTrail logs for signs of data exfiltration and the pre-exfiltration control plane activity that typically precedes it. CloudTrail captures API-level activity across AWS services, making it the primary source for detecting credential abuse, permission escalation, and infrastructure manipulation that enables or constitutes exfiltration.

---

## Scope

These hunts are focused on the following MITRE ATT&CK tactics as they relate to AWS environments:

| Tactic | Relevance |
|---|---|
| **Credential Access** (TA0006) | Key/secret harvesting prior to exfil |
| **Discovery** (TA0007) | Enumeration of S3 buckets, IAM roles, secrets |
| **Defense Evasion** (TA0005) | Logging disablement, policy weakening |
| **Exfiltration** (TA0010) | Direct data plane API abuse, cross-account staging |
| **Persistence** (TA0003) | New key creation, cross-account role trust |

---

## Data Source Assumptions

- CloudTrail is enabled in **all regions** with a multi-region trail.
- Logs are delivered to an S3 bucket and indexed into **Splunk** or **OpenSearch**.
- **CloudTrail Insights** is optional but recommended for anomaly baselining.
- Data plane events (S3 object-level, Lambda, etc.) require **CloudTrail data events** to be explicitly enabled — without this, `GetObject` and `PutObject` calls will not appear in CloudTrail.
- Log latency is typically 5–15 minutes from event time to availability in SIEM.

---

## Key Field Reference

| CloudTrail Field | Description |
|---|---|
| `eventName` | The AWS API action called (e.g., `GetObject`, `AssumeRole`) |
| `eventSource` | AWS service endpoint (e.g., `s3.amazonaws.com`) |
| `userIdentity.arn` | Full ARN of the calling principal |
| `userIdentity.type` | Principal type: `IAMUser`, `AssumedRole`, `Root`, etc. |
| `userIdentity.accessKeyId` | Access key used for the request |
| `sourceIPAddress` | IP address of the caller |
| `userAgent` | Client tool used (e.g., `aws-cli`, `Boto3`, `console`) |
| `errorCode` | Present if the API call was denied or failed |
| `requestParameters` | Input parameters for the API call |
| `responseElements` | Output of the API call |
| `recipientAccountId` | The account that received the event |
| `resources` | ARNs of affected resources |

**Splunk sourcetype:** `aws:cloudtrail`
**OpenSearch index pattern:** `cloudtrail-*`

---

## Tuning Notes

- **Root activity** should always be investigated regardless of volume — there is no legitimate operational reason for routine root usage.
- **`errorCode` filtering:** Many queries look for both successful calls and `AccessDenied` errors. A burst of `AccessDenied` on sensitive APIs is itself a signal (enumeration/credential testing).
- **Baseline before alerting:** `AssumeRole` and `GetSecretValue` are noisy in active environments. Build a 30-day baseline of normal callers and destinations before tuning thresholds.
- **Cross-account events:** Pay attention to `recipientAccountId` values that differ from your known account inventory. Adversaries frequently exfiltrate by staging data into attacker-controlled accounts.
- **IP enrichment:** Enrich `sourceIPAddress` with GeoIP and ASN data. Calls from cloud provider IP ranges (AWS, GCP, Azure) that are not your own infrastructure are worth flagging.

---

## Files

| File | Description |
|---|---|
| `queries.md` | All CloudTrail hunt queries in SPL and OpenSearch DSL |

---

## Related Sections

- [`../vpc_flow_logs/`](../vpc_flow_logs/README.md) — Network-layer exfil signals
- [`../s3_access_logs/`](../s3_access_logs/README.md) — Object-level S3 access patterns
