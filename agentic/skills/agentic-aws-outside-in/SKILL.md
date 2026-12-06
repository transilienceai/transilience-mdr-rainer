---
name: agentic-aws-outside-in
description: Run zero-setup outside-in AWS public catalog probes (14 cross-account APIs including EBS, AMI, RDS, Aurora, DocumentDB, Neptune, Redshift, SSM, PrivateLink, ECR Public, SAR, Image Builder, CloudFormation, FPGA) paired with crt.sh / CertSpotter Certificate Transparency, DNS-over-HTTPS CNAME/TXT enumeration, public web S3 mining, dangling S3 takeover detection, and sample object-key correlation.
---

# Agentic AWS Outside-In & OSINT Probe (`agentic-aws-outside-in`)

Use this skill to see what an autonomous external attacker (ARTEX, Cairn, Pacu) can discover about an **authorized** target AWS account and domain from the outside — **with zero IAM roles or setup inside the target account**.

Every report follows Transilience's **"Unknown is not green"** epistemic contract: outside-in checks never claim an account is "100% secure" because AWS intentionally blocks external `s3:ListBuckets`, `GetObject`-only bucket policies, EC2 Security Groups, and target CloudTrail reads without an authorized internal read-only role.

## What It Probes (Zero Target-Account Setup)

### 1. External OSINT & S3 Correlation (Stdlib Python Only — Zero AWS Creds Needed)
- **Certificate Transparency (`crt.sh` + CertSpotter fallback):** Enumerates CT-logged hostnames under `*.<domain>` and derives candidate bucket names.
- **DNS Enumeration (Cloudflare DoH `CNAME` & `TXT`):** Checks apex + common prefixes (`www`, `assets`, `static`, `cdn`, `files`, `media`, `docs`, `downloads`, `storage`, `s3`, `app`, `api`, `dev`, `staging`) plus top CT hostnames for AWS CNAMEs (`S3`, `CloudFront`, `App Runner`, `Elastic Beanstalk`) and apex TXT records.
- **Dangling S3 CNAME Takeover Check:** Flags any DNS `CNAME` pointing to a non-existent S3 bucket (`HTTP 404 NoSuchBucket`).
- **Public Web S3 Reference Mining:** Scans `https://<domain>` HTML for embedded `*.s3*.amazonaws.com` and `s3://` bucket names.
- **S3 Public Listing & Sensitive Key Correlation:** Tests anonymous `AllUsers` (`GET ?list-type=2&max-keys=10`) and cross-account `AuthenticatedUsers` (`s3:ListObjectsV2`, never downloading object contents), flags high-signal key names (`.env`, `.sql`, `.tfstate`, `.pem`, `backup`, `credentials`, `secret`), and emits an attacker correlation summary.

### 2. All 14 Zero-Name Cross-Account AWS Public Catalogs (Requires Optional `boto3` + Own Probe Account)
Run from **your own** read-only AWS probe account/profile (never needs credentials inside the target account):
- `ec2:DescribeSnapshots(OwnerIds=[target], RestorableByUserIds=['all'])` — Public EBS snapshots
- `ec2:DescribeImages(Owners=[target])` — Public EC2 AMIs
- `ec2:DescribeFpgaImages(Owners=[target])` — Public EC2 FPGA images
- `ec2:DescribeVpcEndpointServices` — Public PrivateLink services (`AcceptanceRequired=False`)
- `rds:DescribeDBSnapshots(IncludePublic=True, SnapshotType='public')` — Public RDS DB snapshots
- `rds:DescribeDBClusterSnapshots(IncludePublic=True, SnapshotType='public')` — Public Aurora snapshots
- `docdb:DescribeDBClusterSnapshots(IncludePublic=True, SnapshotType='public')` — Public DocumentDB snapshots
- `neptune:DescribeDBClusterSnapshots(IncludePublic=True, SnapshotType='public')` — Public Neptune graph snapshots
- `redshift:DescribeClusterSnapshots(OwnerAccount=target)` — Public Redshift snapshots
- `ssm:ListDocuments(Owner=Public)` — Public SSM automation documents
- `ecr-public:DescribeRepositories(registryId=target)` — Public ECR Gallery repositories
- `serverlessrepo:ListApplications` — Public Serverless Application Repository apps
- `imagebuilder:ListImages(owner='Shared')` — Shared/public EC2 Image Builder images
- `cloudformation:ListTypes(Visibility='PUBLIC')` — Public CloudFormation registry extensions

## Quick Start

### Option A: Pure OSINT Mode (`crt.sh` + DNS + Web S3 Mining, Zero AWS Creds)

```bash
python3 agentic/skills/agentic-aws-outside-in/scripts/probe_aws_outside_in.py \
  --domain example.com \
  --org-prefix example \
  --osint-only \
  --json-out outside_in_report.json \
  --md-out outside_in_report.md
```

### Option B: Full Zero-Setup AWS + OSINT Probe (From Your Own Probe Profile)

```bash
python3 agentic/skills/agentic-aws-outside-in/scripts/probe_aws_outside_in.py \
  --account-id 123456789012 \
  --domain example.com \
  --org-prefix example \
  --region us-east-1 \
  --profile your-probe-profile \
  --json-out outside_in_report.json \
  --md-out outside_in_report.md
```

Or pass an explicit probe role in your own scanner account with `--role-arn arn:aws:iam::111122223333:role/OutsideInProbeReadOnly`.

## Minimal Read-Only IAM Policy for Your Probe Account

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "ec2:DescribeSnapshots",
        "ec2:DescribeImages",
        "ec2:DescribeFpgaImages",
        "ec2:DescribeVpcEndpointServices",
        "rds:DescribeDBSnapshots",
        "rds:DescribeDBClusterSnapshots",
        "redshift:DescribeClusterSnapshots",
        "ssm:ListDocuments",
        "s3:ListBucket",
        "ecr-public:DescribeRepositories",
        "serverlessrepo:ListApplications",
        "imagebuilder:ListImages",
        "cloudformation:ListTypes"
      ],
      "Resource": "*"
    }
  ]
}
```

## Authorization & Epistemic Rules

- Only run against AWS accounts and domains you own or hold written authorization to assess.
- Never download or store S3 object contents — inspect object keys/metadata only.
- Treat zero outside-in findings as **Partial Visibility**, never as proof that internal IAM, `GetObject`-only buckets, security groups, or CloudTrail logs are clean. Pair with `agentic-logs-aws` + `agentic-detections-core` for internal CloudTrail detection.
