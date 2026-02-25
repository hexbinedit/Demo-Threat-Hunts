# CloudTrail — Hunt Queries

Each query includes a hypothesis, the attack technique it targets, relevant MITRE ATT&CK technique IDs, and implementations in both Splunk SPL and OpenSearch DSL.

---

## CT-01 — IAM Access Key Creation Outside Normal Patterns

**Hypothesis:** An adversary with IAM write access creates new access keys for existing users to establish persistent, stealthy credential access that survives password resets.

**MITRE ATT&CK:** T1098 (Account Manipulation), T1552.005 (Cloud Instance Metadata API)

**Why it matters:** Newly created access keys are a primary exfiltration mechanism. Attackers create keys on high-privilege users or service accounts, then use them to pull data programmatically.

---

### Splunk SPL

```spl
index=aws_cloudtrail sourcetype="aws:cloudtrail"
    eventName="CreateAccessKey"
| eval target_user = mvindex('requestParameters.userName', 0)
| eval actor = 'userIdentity.arn'
| eval is_self_create = if(like(actor, "%".target_user."%"), "true", "false")
| where is_self_create="false"
| stats count, values(sourceIPAddress) as src_ips, values(userAgent) as agents
    by actor, target_user, awsRegion, _time
| where count > 0
| sort - _time
```

**Analyst Notes:** Self-created keys (a user creating their own key) are common and lower priority. Keys created *by one principal for another* — especially service accounts or high-privilege roles — are the high-value signal. Filter out known automation (e.g., your provisioning pipeline's IAM role ARN).

---

### OpenSearch DSL

```json
{
  "query": {
    "bool": {
      "must": [
        { "term": { "eventName.keyword": "CreateAccessKey" } }
      ],
      "must_not": [
        { "term": { "errorCode.keyword": "AccessDenied" } }
      ]
    }
  },
  "aggs": {
    "by_actor": {
      "terms": { "field": "userIdentity.arn.keyword", "size": 50 },
      "aggs": {
        "target_users": {
          "terms": { "field": "requestParameters.userName.keyword", "size": 10 }
        },
        "source_ips": {
          "terms": { "field": "sourceIPAddress.keyword", "size": 10 }
        }
      }
    }
  },
  "size": 0
}
```

---

## CT-02 — Secrets Manager Bulk Access

**Hypothesis:** An adversary with IAM credentials harvests secrets (database passwords, API keys, tokens) en masse from AWS Secrets Manager as part of credential collection before exfiltration.

**MITRE ATT&CK:** T1555 (Credentials from Password Stores), T1552.007 (Container API)

**Why it matters:** Secrets Manager stores the keys to the kingdom — RDS passwords, third-party API tokens, SSH keys. A single compromised IAM role with `secretsmanager:GetSecretValue` can be used to collect credentials that unlock other exfiltration pathways.

---

### Splunk SPL

```spl
index=aws_cloudtrail sourcetype="aws:cloudtrail"
    eventName="GetSecretValue" eventSource="secretsmanager.amazonaws.com"
| bucket _time span=1h
| stats count as secret_reads, dc(requestParameters.secretId) as unique_secrets,
    values(requestParameters.secretId) as secrets_accessed
    by userIdentity.arn, sourceIPAddress, awsRegion, _time
| where unique_secrets > 5
| sort - unique_secrets
```

**Analyst Notes:** Tune the `unique_secrets > 5` threshold against your environment's baseline. A Lambda function that legitimately reads 20 secrets at startup will generate noise — add known automation ARNs to an allowlist.

---

### OpenSearch DSL

```json
{
  "query": {
    "bool": {
      "must": [
        { "term": { "eventName.keyword": "GetSecretValue" } },
        { "term": { "eventSource.keyword": "secretsmanager.amazonaws.com" } }
      ],
      "must_not": [
        { "term": { "errorCode.keyword": "AccessDenied" } }
      ]
    }
  },
  "aggs": {
    "by_principal": {
      "terms": { "field": "userIdentity.arn.keyword", "size": 50 },
      "aggs": {
        "by_hour": {
          "date_histogram": {
            "field": "@timestamp",
            "calendar_interval": "1h"
          },
          "aggs": {
            "unique_secrets": {
              "cardinality": { "field": "requestParameters.secretId.keyword" }
            }
          }
        }
      }
    }
  },
  "size": 0
}
```

---

## CT-03 — S3 Bucket ACL or Policy Weakening

**Hypothesis:** An adversary modifies S3 bucket policies or ACLs to make buckets publicly accessible or accessible to external accounts, enabling exfiltration without further API calls that would generate per-object log entries.

**MITRE ATT&CK:** T1530 (Data from Cloud Storage), T1098 (Account Manipulation)

**Why it matters:** Making a bucket public or granting cross-account access is one of the most efficient exfiltration paths — the attacker can then simply download bucket contents from outside your environment. This technique also bypasses object-level logging if data events are not enabled.

---

### Splunk SPL

```spl
index=aws_cloudtrail sourcetype="aws:cloudtrail"
    (eventName="PutBucketAcl" OR eventName="PutBucketPolicy" OR eventName="DeleteBucketPolicy")
| spath input=requestParameters path=AccessControlPolicy output=acl_policy
| eval is_public = if(searchmatch("AllUsers") OR searchmatch("AuthenticatedUsers"), "true", "false")
| eval event_summary = eventName." on ".requestParameters.bucketName
| stats count, values(is_public) as public_flag,
    values(sourceIPAddress) as src_ips, values(userAgent) as agents
    by userIdentity.arn, requestParameters.bucketName, awsRegion, _time
| sort - _time
```

**Analyst Notes:** Any `PutBucketPolicy` granting access to `*` (all principals) or to an unknown external account ID in the `Principal` field should be treated as critical. `DeleteBucketPolicy` can also be significant if it removes a restrictive policy.

---

### OpenSearch DSL

```json
{
  "query": {
    "bool": {
      "must": [
        {
          "terms": {
            "eventName.keyword": [
              "PutBucketAcl",
              "PutBucketPolicy",
              "DeleteBucketPolicy"
            ]
          }
        }
      ],
      "must_not": [
        { "term": { "errorCode.keyword": "AccessDenied" } }
      ]
    }
  },
  "aggs": {
    "by_bucket": {
      "terms": { "field": "requestParameters.bucketName.keyword", "size": 50 },
      "aggs": {
        "actors": {
          "terms": { "field": "userIdentity.arn.keyword", "size": 10 }
        },
        "events": {
          "terms": { "field": "eventName.keyword", "size": 5 }
        }
      }
    }
  },
  "size": 0
}
```

---

## CT-04 — Cross-Account Role Assumption to Unknown Accounts

**Hypothesis:** An adversary uses a compromised IAM principal to assume a role in an external or attacker-controlled AWS account, enabling them to stage or exfiltrate data under a different account identity.

**MITRE ATT&CK:** T1199 (Trusted Relationship), T1078.004 (Valid Accounts: Cloud Accounts)

**Why it matters:** Cross-account `AssumeRole` is a built-in AWS capability that is frequently abused. Attackers who compromise a high-privilege role can pivot to an account they control, making subsequent exfiltration activity appear to originate from that external account.

---

### Splunk SPL

```spl
| inputlookup known_aws_accounts.csv as allowed_accounts
| append [
    search index=aws_cloudtrail sourcetype="aws:cloudtrail"
        eventName="AssumeRole"
    | eval assumed_account = replace('requestParameters.roleArn', "arn:aws:iam::(\d+):.*", "\1")
    | table _time, userIdentity.arn, requestParameters.roleArn, assumed_account,
        sourceIPAddress, awsRegion, userAgent
]
| stats count by assumed_account, userIdentity.arn, requestParameters.roleArn
| lookup known_aws_accounts.csv account_id as assumed_account OUTPUT account_name
| where isnull(account_name)
| sort - count
```

**Analyst Notes:** This query requires a lookup file `known_aws_accounts.csv` with columns `account_id` and `account_name` containing your organization's known AWS account inventory. Any `AssumeRole` to an account not in this list is the signal. Maintain this lookup via your AWS Organizations account list.

---

### OpenSearch DSL

```json
{
  "query": {
    "bool": {
      "must": [
        { "term": { "eventName.keyword": "AssumeRole" } }
      ],
      "must_not": [
        { "term": { "errorCode.keyword": "AccessDenied" } },
        {
          "terms": {
            "requestParameters.roleArn.keyword": [
              "arn:aws:iam::111122223333:role/known-role-1",
              "arn:aws:iam::444455556666:role/known-role-2"
            ]
          }
        }
      ]
    }
  },
  "aggs": {
    "by_assumed_role": {
      "terms": { "field": "requestParameters.roleArn.keyword", "size": 100 },
      "aggs": {
        "calling_principals": {
          "terms": { "field": "userIdentity.arn.keyword", "size": 10 }
        },
        "source_ips": {
          "terms": { "field": "sourceIPAddress.keyword", "size": 10 }
        }
      }
    }
  },
  "size": 0
}
```

**Analyst Notes:** Replace the `must_not.terms` list with your known internal role ARNs. In production, drive this from a dynamic allowlist or reference index rather than hardcoding values.

---

## CT-05 — CloudTrail Logging Disruption

**Hypothesis:** An adversary disables or modifies CloudTrail trails to create a blind spot before conducting exfiltration activity, reducing the likelihood of detection.

**MITRE ATT&CK:** T1562.008 (Impair Defenses: Disable Cloud Logs)

**Why it matters:** Disabling CloudTrail is a pre-attack indicator. If an adversary has sufficient IAM permissions, they may attempt to stop logging immediately before a large exfiltration operation. This query itself may only fire once — but that single event is critical.

---

### Splunk SPL

```spl
index=aws_cloudtrail sourcetype="aws:cloudtrail"
    (eventName="StopLogging"
     OR eventName="DeleteTrail"
     OR eventName="UpdateTrail"
     OR eventName="PutEventSelectors")
| eval action_severity = case(
    eventName="StopLogging", "CRITICAL",
    eventName="DeleteTrail", "CRITICAL",
    eventName="UpdateTrail", "HIGH",
    eventName="PutEventSelectors", "MEDIUM",
    true(), "LOW"
  )
| table _time, action_severity, eventName, userIdentity.arn,
    requestParameters.name, sourceIPAddress, awsRegion, userAgent
| sort - action_severity, _time
```

**Analyst Notes:** `StopLogging` and `DeleteTrail` are almost never legitimate operational actions in a mature environment. `PutEventSelectors` can be used to narrow event capture (e.g., removing data event logging) which is a subtler form of log evasion.

---

### OpenSearch DSL

```json
{
  "query": {
    "bool": {
      "must": [
        {
          "terms": {
            "eventName.keyword": [
              "StopLogging",
              "DeleteTrail",
              "UpdateTrail",
              "PutEventSelectors"
            ]
          }
        }
      ]
    }
  },
  "sort": [
    { "@timestamp": { "order": "desc" } }
  ],
  "_source": [
    "@timestamp",
    "eventName",
    "userIdentity.arn",
    "requestParameters.name",
    "sourceIPAddress",
    "awsRegion",
    "userAgent",
    "errorCode"
  ],
  "size": 100
}
```

---

## CT-06 — Anomalous API Calls from Non-Console User Agents

**Hypothesis:** Legitimate users typically access AWS via the console or known internal tooling. Programmatic access using uncommon user agents (curl, python-requests, custom scripts) from an IAM user that normally uses the console may indicate credential theft and scripted exfiltration.

**MITRE ATT&CK:** T1078.004 (Valid Accounts: Cloud Accounts), T1059 (Command and Scripting Interpreter)

**Why it matters:** Stolen credentials used in custom exfiltration scripts will often present with raw HTTP client user agents. Correlating user agent shifts against a principal's historical behavior surfaces credential misuse quickly.

---

### Splunk SPL

```spl
index=aws_cloudtrail sourcetype="aws:cloudtrail"
    userIdentity.type="IAMUser"
| eval ua_category = case(
    match(userAgent, "console\.aws\.amazon\.com"), "console",
    match(userAgent, "aws-cli"), "aws-cli",
    match(userAgent, "[Bb]oto"), "boto-sdk",
    match(userAgent, "Terraform|terraform"), "terraform",
    match(userAgent, "curl|wget|python-requests|python-urllib|go-http"), "raw-client",
    true(), "other"
  )
| stats dc(ua_category) as ua_diversity, values(ua_category) as categories,
    count by userIdentity.userName, awsRegion
| where ua_diversity > 2 OR (isnotnull(mvfind(categories, "raw-client")) AND isnotnull(mvfind(categories, "console")))
| sort - ua_diversity
```

**Analyst Notes:** A user who has only ever used the console suddenly appearing with `python-requests` or `curl` is the primary signal. `ua_diversity > 2` flags principals exhibiting unusually broad tooling patterns. Tune out known DevOps users who legitimately use both CLI and console.

---

### OpenSearch DSL

```json
{
  "query": {
    "bool": {
      "must": [
        { "term": { "userIdentity.type.keyword": "IAMUser" } },
        {
          "regexp": {
            "userAgent.keyword": ".*(curl|wget|python-requests|python-urllib|go-http|libwww).*"
          }
        }
      ],
      "must_not": [
        { "term": { "errorCode.keyword": "AccessDenied" } }
      ]
    }
  },
  "aggs": {
    "by_user": {
      "terms": { "field": "userIdentity.userName.keyword", "size": 50 },
      "aggs": {
        "user_agents": {
          "terms": { "field": "userAgent.keyword", "size": 10 }
        },
        "event_types": {
          "terms": { "field": "eventName.keyword", "size": 10 }
        },
        "source_ips": {
          "terms": { "field": "sourceIPAddress.keyword", "size": 10 }
        }
      }
    }
  },
  "size": 0
}
```

---

## CT-07 — Data Exfiltration via EC2 AMI or Snapshot Sharing to External Accounts

**Hypothesis:** An adversary with EC2 access copies sensitive AMIs or EBS snapshots and shares them with an external AWS account, effectively exfiltrating entire disk images including any data at rest.

**MITRE ATT&CK:** T1537 (Transfer Data to Cloud Account)

**Why it matters:** Snapshot exfiltration is a high-volume, low-noise technique. A single `ModifySnapshotAttribute` call can expose an entire EBS volume to an external account. This bypasses S3-focused detections entirely and can exfiltrate entire databases or application filesystems.

---

### Splunk SPL

```spl
index=aws_cloudtrail sourcetype="aws:cloudtrail"
    (eventName="ModifySnapshotAttribute" OR eventName="ModifyImageAttribute")
    eventSource="ec2.amazonaws.com"
| spath input=requestParameters path=createVolumePermission.add.items{}.userId output=shared_accounts
| spath input=requestParameters path=launchPermission.add.items{}.userId output=shared_ami_accounts
| eval target_accounts = mvappend(shared_accounts, shared_ami_accounts)
| where isnotnull(target_accounts)
| mvexpand target_accounts
| lookup known_aws_accounts.csv account_id as target_accounts OUTPUT account_name
| where isnull(account_name) OR account_name=""
| stats count, values(requestParameters.snapshotId) as snapshots,
    values(requestParameters.imageId) as amis
    by userIdentity.arn, target_accounts, awsRegion, _time
| sort - _time
```

**Analyst Notes:** Any snapshot or AMI shared with an account not in your known accounts list is a critical finding. Also look for shares to `all` (public) which is caught by checking for `group=all` in `requestParameters`. This technique was used in several high-profile cloud breaches.

---

### OpenSearch DSL

```json
{
  "query": {
    "bool": {
      "must": [
        {
          "terms": {
            "eventName.keyword": [
              "ModifySnapshotAttribute",
              "ModifyImageAttribute"
            ]
          }
        },
        { "term": { "eventSource.keyword": "ec2.amazonaws.com" } }
      ],
      "must_not": [
        { "term": { "errorCode.keyword": "AccessDenied" } }
      ]
    }
  },
  "aggs": {
    "by_actor": {
      "terms": { "field": "userIdentity.arn.keyword", "size": 50 },
      "aggs": {
        "resources": {
          "terms": {
            "script": {
              "source": "def snap = doc['requestParameters.snapshotId.keyword']; def img = doc['requestParameters.imageId.keyword']; return snap.size() > 0 ? snap.value : (img.size() > 0 ? img.value : 'unknown')"
            },
            "size": 20
          }
        }
      }
    }
  },
  "size": 50,
  "_source": [
    "@timestamp",
    "eventName",
    "userIdentity.arn",
    "requestParameters",
    "sourceIPAddress",
    "awsRegion"
  ]
}
```
