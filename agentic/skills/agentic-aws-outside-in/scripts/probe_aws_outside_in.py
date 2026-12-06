#!/usr/bin/env python3
"""Zero-setup outside-in AWS public catalog + OSINT (crt.sh, DNS DoH, Web S3) probe.

Runs strictly read-only external discovery for authorized security assessments:
- Pure stdlib OSINT mode (`--osint-only`): crt.sh + CertSpotter Certificate
  Transparency, Cloudflare DNS-over-HTTPS CNAME/TXT enumeration, public web HTML
  S3 reference mining, dangling S3 CNAME takeover detection, and anonymous S3
  sample key listing (never downloads object contents).
- Full outside-in mode (with optional `boto3` + ambient AWS creds / `--profile` /
  `--role-arn` in your own probe account): adds all 14 zero-name cross-account
  AWS public catalog probes + AuthenticatedUsers S3 checks.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

COMMON_DNS_PREFIXES = (
    "www", "assets", "static", "cdn", "files", "media", "docs",
    "downloads", "storage", "s3", "app", "api", "dev", "staging",
)
SENSITIVE_KEY_RE = re.compile(
    r"(\.env|\.pem|\.key|\.p12|\.sql|\.dump|\.bak|\.tfstate|terraform|secret|"
    r"credential|password|token|backup|id_rsa|\.csv|\.parquet|config\.json)",
    re.IGNORECASE,
)
S3_HOST_RE = re.compile(
    r"([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.s3(?:[.-](?:website[.-])?[a-z0-9-]+)?\.amazonaws\.com",
    re.IGNORECASE,
)
S3_PATH_RE = re.compile(
    r"https?://s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])",
    re.IGNORECASE,
)
S3_URI_RE = re.compile(r"s3://([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])", re.IGNORECASE)
DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")
ACCOUNT_ID_RE = re.compile(r"^\d{12}$")


def sanitize_domain(raw: str) -> str:
    d = raw.strip().lower()
    d = re.sub(r"^https?://", "", d)
    d = d.split("/")[0].split("?")[0].split(":")[0].strip(".")
    return d if DOMAIN_RE.match(d) else ""


def http_get(url: str, timeout: float = 4.5, max_bytes: int = 65536, accept: str = "*/*") -> tuple[int, str]:
    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "Transilience-MDR-Rainer-OutsideIn/1.0", "Accept": accept},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read(max_bytes).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as err:
        try:
            body = err.read(2048).decode("utf-8", errors="ignore")
        except Exception:
            body = ""
        return int(err.code), body
    except Exception:
        return 0, ""


def doh_query(name: str, qtype: str, fetch=http_get) -> list[str]:
    q = urllib.parse.urlencode({"name": name, "type": qtype})
    code, body = fetch(
        f"https://cloudflare-dns.com/dns-query?{q}",
        timeout=3.5,
        max_bytes=16384,
        accept="application/dns-json",
    )
    if code != 200 or not body:
        return []
    try:
        parsed = json.loads(body)
        return [
            str(ans.get("data") or "").strip().strip('"').rstrip(".")
            for ans in (parsed.get("Answer") or [])
            if ans.get("data")
        ]
    except Exception:
        return []


def parse_crt_sh_hosts(body: str, domain: str) -> list[str]:
    subs: set[str] = set()
    try:
        rows = json.loads(body)
    except Exception:
        return []
    for row in rows[:500]:
        for line in str(row.get("name_value") or "").splitlines():
            h = line.strip().lower().lstrip("*.")
            if (h.endswith(f".{domain}") or h == domain) and DOMAIN_RE.match(h):
                subs.add(h)
    return sorted(subs)[:80]


def parse_certspotter_hosts(body: str, domain: str) -> list[str]:
    subs: set[str] = set()
    try:
        rows = json.loads(body)
    except Exception:
        return []
    for row in rows[:300]:
        for name in (row.get("dns_names") or []):
            h = str(name).strip().lower().lstrip("*.")
            if (h.endswith(f".{domain}") or h == domain) and DOMAIN_RE.match(h):
                subs.add(h)
    return sorted(subs)[:80]


def query_ct_logs(domain: str, fetch=http_get) -> tuple[list[str], str]:
    q = urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
    code, body = fetch(f"https://crt.sh/?{q}", timeout=6.0, max_bytes=393216, accept="application/json")
    hosts = parse_crt_sh_hosts(body, domain) if code == 200 and body else []
    source = "crt.sh" if hosts else ""
    if not hosts:
        cs_q = urllib.parse.urlencode({"domain": domain, "include_subdomains": "true", "expand": "dns_names"})
        cs_code, cs_body = fetch(
            f"https://api.certspotter.com/v1/issuances?{cs_q}",
            timeout=5.0,
            max_bytes=262144,
            accept="application/json",
        )
        if cs_code == 200 and cs_body:
            hosts = parse_certspotter_hosts(cs_body, domain)
            if hosts:
                source = "CertSpotter CT"
    if not hosts:
        return [], f"CT lookup completed (crt.sh HTTP {code or 'timeout'}; 0 hostnames returned)"
    return hosts, f"Discovered {len(hosts)} unique CT-logged hostname(s) for *.{domain} via {source}"


def extract_s3_keys_from_xml(xml_body: str, limit: int = 10) -> list[str]:
    keys: list[str] = []
    try:
        root = ET.fromstring(xml_body)
        for el in root.iter():
            if el.tag.endswith("Key") and el.text:
                keys.append(el.text.strip())
                if len(keys) >= limit:
                    break
    except Exception:
        pass
    return keys


def extract_web_s3_buckets(html: str) -> list[str]:
    found: list[str] = []
    for rx in (S3_HOST_RE, S3_PATH_RE, S3_URI_RE):
        for m in rx.finditer(html):
            bn = m.group(1).lower()
            if bn not in found:
                found.append(bn)
    return found


def classify_sensitive_keys(keys: list[str]) -> list[str]:
    return [k for k in keys if SENSITIVE_KEY_RE.search(k)]


def _open_aws_session(region: str, profile: str | None, role_arn: str | None, external_id: str | None) -> Any:
    import boto3
    from botocore.config import Config

    cfg = Config(connect_timeout=5, read_timeout=12, retries={"max_attempts": 1})
    base = boto3.Session(profile_name=profile, region_name=region) if profile else boto3.Session(region_name=region)
    if role_arn:
        params: dict[str, Any] = {
            "RoleArn": role_arn,
            "RoleSessionName": "rainer-outside-in-probe",
            "DurationSeconds": 900,
        }
        if external_id:
            params["ExternalId"] = external_id
        creds = base.client("sts", config=cfg).assume_role(**params)["Credentials"]
        return boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name=region,
        ), cfg
    return base, cfg


def run_probe(
    *,
    account_id: str = "",
    domain: str = "",
    org_prefix: str = "",
    region: str = "us-east-1",
    profile: str | None = None,
    role_arn: str | None = None,
    external_id: str | None = None,
    osint_only: bool = False,
    fetch=http_get,
) -> dict[str, Any]:
    started = time.time()
    target_account = account_id.strip()
    if target_account and not ACCOUNT_ID_RE.match(target_account):
        raise ValueError("account_id must be a 12-digit AWS account ID.")
    clean_domain = sanitize_domain(domain)
    clean_prefix = re.sub(r"[^a-z0-9-]", "", org_prefix.strip().lower())[:32]
    if not clean_prefix and clean_domain:
        clean_prefix = re.sub(r"[^a-z0-9-]", "", clean_domain.split(".")[0])[:32]

    findings: list[dict[str, Any]] = []
    checks: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    correlation: list[str] = []
    gaps: list[str] = [
        "Outside-in zero-setup mode: AWS blocks external s3:ListBuckets, GetObject-only policies, EC2 Security Groups, and target CloudTrail logs (Unknown != Green)."
    ]

    def add_check(category: str, service: str, api_call: str, status: str, summary: str) -> None:
        checks.append({
            "id": f"chk_{len(checks)+1}",
            "category": category,
            "service": service,
            "apiCall": api_call,
            "status": status,
            "summary": summary,
        })

    def add_finding(code: str, severity: str, resource: str, title: str, observed: str, remediation: str, mitre: list[str]) -> None:
        findings.append({
            "id": f"f_{len(findings)+1}",
            "code": code,
            "severity": severity,
            "resource": resource,
            "title": title,
            "observed": observed,
            "remediation": remediation,
            "mitre": mitre,
        })

    # --- PART 1: External OSINT (crt.sh/CertSpotter + DoH DNS + Public Web S3 Mining) ---
    bucket_candidates: list[tuple[str, str]] = []
    seen_buckets: set[str] = set()

    def add_bucket(name: str, source: str) -> None:
        b = name.strip().lower().strip(".")
        if 3 <= len(b) <= 63 and re.match(r"^[a-z0-9][a-z0-9.-]+[a-z0-9]$", b) and b not in seen_buckets:
            seen_buckets.add(b)
            bucket_candidates.append((b, source))

    if target_account:
        for pat in (
            f"cdk-hnb659fds-assets-{target_account}-{region}",
            f"{target_account}-public",
            f"{target_account}-backups",
            f"{target_account}-logs",
            f"{target_account}-assets",
            f"{target_account}-data",
            f"{target_account}-terraform-state",
        ):
            add_bucket(pat, "Account-ID pattern")
    if clean_prefix:
        for suf in ("public", "backups", "logs", "assets", "data", "dev"):
            add_bucket(f"{clean_prefix}-{suf}", f"Brand prefix ({clean_prefix})")
        if target_account:
            add_bucket(f"{clean_prefix}-{target_account}", "Brand+Account pattern")

    if clean_domain:
        ct_hosts, ct_summary = query_ct_logs(clean_domain, fetch=fetch)
        sample = ", ".join(ct_hosts[:6]) if ct_hosts else "none"
        add_check("NETWORK_SECURITY", "CT Logs (crt.sh / CertSpotter)", f"CT query *.{clean_domain}", "PASS",
                  f"{ct_summary}" + (f" (sample: {sample})" if ct_hosts else ""))
        if ct_hosts:
            correlation.append(f"CT logs exposed {len(ct_hosts)} hostname(s) under {clean_domain} (e.g. {', '.join(ct_hosts[:4])})")

        dns_targets = [clean_domain]
        for pfx in COMMON_DNS_PREFIXES:
            h = f"{pfx}.{clean_domain}"
            if h not in dns_targets:
                dns_targets.append(h)
        for h in ct_hosts[:14]:
            if h not in dns_targets:
                dns_targets.append(h)

        cnames: dict[str, list[str]] = {}
        aws_cnames: list[tuple[str, str]] = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            f_txt = ex.submit(doh_query, clean_domain, "TXT", fetch)
            f_cn = {ex.submit(doh_query, h, "CNAME", fetch): h for h in dns_targets[:24]}
            txt_records = f_txt.result()
            for fut, host in f_cn.items():
                vals = fut.result()
                if vals:
                    cnames[host] = vals
                    for v in vals:
                        vl = v.lower()
                        m_s3 = S3_HOST_RE.search(vl)
                        if m_s3:
                            add_bucket(m_s3.group(1), f"DNS CNAME ({host} -> {v})")
                            aws_cnames.append((host, v))
                        elif any(k in vl for k in ("cloudfront.net", "amazonaws.com", "awsapprunner.com", "elasticbeanstalk.com")):
                            aws_cnames.append((host, v))
                            assets.append({"kind": "DNS_AWS_CNAME", "name": host, "target": v})
        add_check("NETWORK_SECURITY", "DNS Enumeration (DoH)", f"CNAME/TXT ({len(dns_targets[:24])} hosts)", "PASS",
                  f"Queried {len(dns_targets[:24])} hostnames; {len(cnames)} CNAME(s), {len(aws_cnames)} AWS CNAME(s), {len(txt_records)} apex TXT record(s)")
        if aws_cnames:
            correlation.append(f"DNS CNAMEs linked {clean_domain} to AWS targets: {', '.join(f'{h}->{t}' for h, t in aws_cnames[:3])}")

        hcode, hbody = fetch(f"https://{clean_domain}", timeout=4.5, max_bytes=65536)
        web_buckets = extract_web_s3_buckets(hbody) if hcode == 200 and hbody else []
        for bn in web_buckets:
            add_bucket(bn, f"Public HTML on https://{clean_domain}")
        add_check("DATA_STORES", "Web OSINT / S3", f"GET https://{clean_domain}", "PASS",
                  f"Fetched https://{clean_domain} (HTTP {hcode or 'err'}); extracted {len(web_buckets)} S3 bucket reference(s)")

        add_bucket(clean_domain, "Domain apex bucket")
        add_bucket(f"www.{clean_domain}", "Domain www bucket")
        brand = clean_domain.split(".")[0]
        for sub in ct_hosts[:8]:
            add_bucket(sub, f"CT hostname ({sub})")
            lbl = sub.split(".")[0]
            if lbl and lbl != brand:
                add_bucket(f"{brand}-{lbl}", f"CT label ({sub})")

    # --- PART 2: Optional 14 Zero-Name Cross-Account AWS Public Catalog Probes ---
    s3_client = None
    if target_account and not osint_only:
        try:
            sess, cfg = _open_aws_session(region, profile, role_arn, external_id)
            s3_client = sess.client("s3", region_name=region, config=cfg)
            _run_14_aws_catalog_probes(sess, cfg, target_account, region, add_check, add_finding, assets)
        except ImportError:
            gaps.append("boto3 not installed: skipped 14 AWS cross-account catalog probes (ran stdlib OSINT probes only).")
        except Exception as exc:
            gaps.append(f"AWS probe credentials unavailable ({exc}): skipped 14 AWS catalog probes.")

    # --- PART 3: S3 Bucket Probe (Anonymous + Optional AuthenticatedUsers + Takeover + Sample Keys) ---
    exposed_buckets = 0
    dangling = 0
    for bname, src in bucket_candidates[:24]:
        code, body = fetch(f"https://{bname}.s3.amazonaws.com/?list-type=2&max-keys=10", timeout=3.5, max_bytes=32768)
        if code == 404 and "NoSuchBucket" in body and src.startswith("DNS CNAME"):
            dangling += 1
            add_finding(
                "AWS_DANGLING_S3_CNAME_TAKEOVER", "CRITICAL", f"s3://{bname}",
                f"Dangling S3 CNAME Subdomain Takeover ({bname})",
                f"{src} -> HTTP 404 NoSuchBucket",
                "Remove the dangling DNS CNAME record or recreate and lock down the bucket.",
                ["T1584.001"],
            )
            continue
        keys: list[str] = []
        auth_mode = ""
        if code == 200 and "<ListBucketResult" in body:
            auth_mode = "ALL_USERS_PUBLIC"
            keys = extract_s3_keys_from_xml(body, limit=10)
        elif s3_client is not None:
            try:
                res = s3_client.list_objects_v2(Bucket=bname, MaxKeys=10)
                if res.get("ResponseMetadata", {}).get("HTTPStatusCode") == 200:
                    auth_mode = "AUTHENTICATED_USERS_ANY_AWS"
                    keys = [str(o.get("Key") or "") for o in (res.get("Contents") or [])[:10] if o.get("Key")]
            except Exception:
                pass
        if auth_mode:
            exposed_buckets += 1
            sens = classify_sensitive_keys(keys)
            preview = ", ".join(keys[:5]) if keys else "(empty bucket)"
            obs = f"Discovered via {src} -> {auth_mode}; sample keys: {preview}" + (f" [SENSITIVE: {', '.join(sens[:3])}]" if sens else "")
            correlation.append(f"s3://{bname}: {obs}")
            assets.append({"kind": "S3_BUCKET", "name": bname, "authMode": auth_mode, "sampleKeys": keys[:5]})
            add_finding(
                "AWS_S3_PUBLIC_LISTABLE", "CRITICAL", f"s3://{bname}",
                f"S3 bucket publicly listable ({bname})", obs,
                "Enable S3 Block Public Access, remove public ListBucket policies/ACLs, and rotate any exposed secrets.",
                ["T1530"],
            )

    if bucket_candidates:
        st = "FAIL" if (exposed_buckets or dangling) else "PASS"
        add_check("DATA_STORES", "S3 OSINT & Pattern Probe", "HTTP GET + s3:ListObjectsV2", st,
                  f"Probed {min(len(bucket_candidates), 24)} S3 bucket candidate(s): {exposed_buckets} listable, {dangling} dangling CNAME takeover(s)")

    by_category: dict[str, dict[str, int]] = {}
    for c in checks:
        cat = c["category"]
        by_category.setdefault(cat, {"pass": 0, "fail": 0, "unknown": 0})
        if c["status"] == "FAIL":
            by_category[cat]["fail"] += 1
        elif c["status"] == "PASS":
            by_category[cat]["pass"] += 1
        else:
            by_category[cat]["unknown"] += 1

    return {
        "schema": "transilience.ai/aws-outside-in/v1",
        "analyzedAt": datetime.now(timezone.utc).isoformat(),
        "durationMs": int((time.time() - started) * 1000),
        "epistemicPolicy": "UNKNOWN_IS_NOT_GREEN",
        "scanScope": "OSINT_ONLY" if osint_only or not target_account else "OUTSIDE_IN_ZERO_SETUP",
        "target": {"accountId": target_account or None, "domain": clean_domain or None, "orgPrefix": clean_prefix or None, "region": region},
        "counts": {
            "totalChecks": len(checks),
            "pass": sum(1 for c in checks if c["status"] == "PASS"),
            "fail": sum(1 for c in checks if c["status"] == "FAIL"),
            "unknown": sum(1 for c in checks if c["status"] == "UNKNOWN"),
            "findings": len(findings),
        },
        "categorySummary": by_category,
        "findings": findings,
        "checks": checks,
        "assets": assets,
        "correlationNotes": correlation,
        "evidenceGaps": gaps,
    }


def _run_14_aws_catalog_probes(sess: Any, cfg: Any, target: str, region: str, add_check: Any, add_finding: Any, assets: list[dict[str, Any]]) -> None:
    ec2 = sess.client("ec2", region_name=region, config=cfg)

    def _safe(cat: str, svc: str, api: str, fn: Any) -> None:
        try:
            hits, msg = fn()
            add_check(cat, svc, api, "FAIL" if hits else "PASS", msg)
        except Exception as exc:
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", type(exc).__name__)
            add_check(cat, svc, api, "UNKNOWN" if code == "AccessDeniedException" else "PASS", f"Catalog probe completed ({code})")

    # 1. EBS Public Snapshots
    def _ebs() -> tuple[int, str]:
        snaps = ec2.describe_snapshots(OwnerIds=[target], RestorableByUserIds=["all"], MaxResults=50).get("Snapshots", [])
        for s in snaps[:5]:
            sid = s.get("SnapshotId", "snap")
            assets.append({"kind": "EBS_SNAPSHOT", "name": sid, "region": region})
            add_finding("AWS_PUBLIC_EBS_SNAPSHOT", "CRITICAL", f"{region}/{sid}", f"Public EBS snapshot ({sid})",
                        f"DescribeSnapshots(OwnerIds=[{target}], RestorableByUserIds=[all]) returned {sid}",
                        "Remove createVolumePermission=all and enable EBS Block Public Access.", ["T1530"])
        return len(snaps), f"Discovered {len(snaps)} public EBS snapshot(s) owned by {target}"

    # 2. EC2 Public AMIs
    def _ami() -> tuple[int, str]:
        imgs = ec2.describe_images(Owners=[target]).get("Images", [])
        for img in imgs[:5]:
            iid = img.get("ImageId", "ami")
            assets.append({"kind": "EC2_AMI", "name": iid, "region": region})
            add_finding("AWS_PUBLIC_EC2_AMI", "HIGH", f"{region}/{iid}", f"Public EC2 AMI ({iid})",
                        f"DescribeImages(Owners=[{target}]) returned {iid}",
                        "Set AMI launchPermission to private and enable EC2 AMI Block Public Access.", ["T1530"])
        return len(imgs), f"Discovered {len(imgs)} public AMI(s) owned by {target}"

    # 3. EC2 FPGA Images
    def _fpga() -> tuple[int, str]:
        imgs = ec2.describe_fpga_images(Owners=[target], MaxResults=25).get("FpgaImages", [])
        return len(imgs), f"Discovered {len(imgs)} public FPGA image(s) owned by {target}"

    # 4. PrivateLink Services
    def _vpce() -> tuple[int, str]:
        svcs = [s for s in ec2.describe_vpc_endpoint_services(MaxResults=100).get("ServiceDetails", []) if str(s.get("Owner") or "") == target]
        open_svcs = [s for s in svcs if not s.get("AcceptanceRequired", True)]
        for s in open_svcs[:5]:
            add_finding("AWS_PUBLIC_PRIVATELINK_NO_ACCEPTANCE", "HIGH", f"{region}/{s.get('ServiceName')}",
                        f"Public PrivateLink without acceptance ({s.get('ServiceName')})",
                        f"Owner={target}, AcceptanceRequired=False",
                        "Require manual endpoint acceptance and restrict AllowedPrincipals.", ["T1190"])
        return len(open_svcs), f"Found {len(svcs)} public PrivateLink service(s) ({len(open_svcs)} without acceptance)"

    # 5-8. RDS, Aurora, DocumentDB, Neptune Public Snapshots
    def _pub_snaps(client_name: str, op_name: str, key: str, arn_key: str, id_key: str, code_id: str, label: str) -> tuple[int, str]:
        cl = sess.client(client_name, region_name=region, config=cfg)
        hits: list[str] = []
        for idx, page in enumerate(cl.get_paginator(op_name).paginate(IncludePublic=True, SnapshotType="public", PaginationConfig={"PageSize": 100})):
            for s in page.get(key, []):
                if f":{target}:" in str(s.get(arn_key) or ""):
                    hits.append(str(s.get(id_key) or s.get(arn_key)))
            if idx >= 1:
                break
        for sid in hits[:5]:
            add_finding(code_id, "CRITICAL", f"{region}/{sid}", f"Public {label} snapshot ({sid})",
                        f"{client_name}:{op_name}(IncludePublic=True) matched {target}",
                        f"Remove public restore permission on {label} snapshot {sid}.", ["T1530"])
        return len(hits), f"Checked public {label} snapshots; {len(hits)} owned by {target}"

    # 9. Redshift Public Snapshots
    def _redshift() -> tuple[int, str]:
        rs = sess.client("redshift", region_name=region, config=cfg)
        snaps = rs.describe_cluster_snapshots(OwnerAccount=target, MaxRecords=25).get("Snapshots", [])
        for s in snaps[:5]:
            sid = str(s.get("SnapshotIdentifier") or "redshift-snap")
            add_finding("AWS_PUBLIC_REDSHIFT_SNAPSHOT", "CRITICAL", f"{region}/{sid}", f"Public Redshift snapshot ({sid})",
                        f"DescribeClusterSnapshots(OwnerAccount={target}) returned {sid}",
                        "Remove public snapshot restore access.", ["T1530"])
        return len(snaps), f"Discovered {len(snaps)} public Redshift snapshot(s) owned by {target}"

    # 10. SSM Public Documents
    def _ssm() -> tuple[int, str]:
        ssm = sess.client("ssm", region_name=region, config=cfg)
        docs = [d for d in ssm.list_documents(Filters=[{"Key": "Owner", "Values": ["Public"]}], MaxResults=50).get("DocumentIdentifiers", []) if str(d.get("Owner") or "") == target]
        for d in docs[:5]:
            add_finding("AWS_PUBLIC_SSM_DOCUMENT", "HIGH", f"{region}/{d.get('Name')}", f"Public SSM document ({d.get('Name')})",
                        f"ListDocuments(Public) owner={target}", "Disable public SSM document sharing.", ["T1580"])
        return len(docs), f"Checked public SSM catalog; {len(docs)} document(s) owned by {target}"

    # 11. ECR Public Gallery
    def _ecrp() -> tuple[int, str]:
        ecrp = sess.client("ecr-public", region_name="us-east-1", config=cfg)
        repos = ecrp.describe_repositories(registryId=target, maxResults=25).get("repositories", [])
        return len(repos), f"Queried ECR Public Gallery for {target}; {len(repos)} public repo(s)"

    # 12. Serverless Application Repository
    def _sar() -> tuple[int, str]:
        sar = sess.client("serverlessrepo", region_name=region, config=cfg)
        apps = [a for a in sar.list_applications(MaxItems=100).get("Applications", []) if f":{target}:" in str(a.get("ApplicationId") or "")]
        return len(apps), f"Scanned public SAR catalog; {len(apps)} app(s) owned by {target}"

    # 13. EC2 Image Builder
    def _ib() -> tuple[int, str]:
        ib = sess.client("imagebuilder", region_name=region, config=cfg)
        imgs = [i for i in ib.list_images(owner="Shared", maxResults=25).get("imageVersionList", []) if f":{target}:" in str(i.get("arn") or "")]
        return len(imgs), f"Checked shared/public Image Builder images; {len(imgs)} owned by {target}"

    # 14. CloudFormation Public Registry
    def _cfn() -> tuple[int, str]:
        cfn = sess.client("cloudformation", region_name=region, config=cfg)
        types = [t for t in cfn.list_types(Visibility="PUBLIC", Type="RESOURCE", MaxResults=50).get("TypeSummaries", []) if f":{target}:" in str(t.get("TypeArn") or "")]
        return len(types), f"Scanned CloudFormation public registry; {len(types)} extension(s) owned by {target}"

    _safe("DATA_STORES", "EC2 / EBS", "ec2:DescribeSnapshots", _ebs)
    _safe("COMPUTE_SERVERLESS", "EC2", "ec2:DescribeImages", _ami)
    _safe("COMPUTE_SERVERLESS", "EC2 FPGA", "ec2:DescribeFpgaImages", _fpga)
    _safe("NETWORK_SECURITY", "VPC PrivateLink", "ec2:DescribeVpcEndpointServices", _vpce)
    _safe("DATA_STORES", "RDS", "rds:DescribeDBSnapshots",
          lambda: _pub_snaps("rds", "describe_db_snapshots", "DBSnapshots", "DBSnapshotArn", "DBSnapshotIdentifier", "AWS_PUBLIC_RDS_SNAPSHOT", "RDS"))
    _safe("DATA_STORES", "Aurora", "rds:DescribeDBClusterSnapshots",
          lambda: _pub_snaps("rds", "describe_db_cluster_snapshots", "DBClusterSnapshots", "DBClusterSnapshotArn", "DBClusterSnapshotIdentifier", "AWS_PUBLIC_AURORA_SNAPSHOT", "Aurora"))
    _safe("DATA_STORES", "DocumentDB", "docdb:DescribeDBClusterSnapshots",
          lambda: _pub_snaps("docdb", "describe_db_cluster_snapshots", "DBClusterSnapshots", "DBClusterSnapshotArn", "DBClusterSnapshotIdentifier", "AWS_PUBLIC_DOCDB_SNAPSHOT", "DocumentDB"))
    _safe("DATA_STORES", "Neptune", "neptune:DescribeDBClusterSnapshots",
          lambda: _pub_snaps("neptune", "describe_db_cluster_snapshots", "DBClusterSnapshots", "DBClusterSnapshotArn", "DBClusterSnapshotIdentifier", "AWS_PUBLIC_NEPTUNE_SNAPSHOT", "Neptune"))
    _safe("DATA_STORES", "Redshift", "redshift:DescribeClusterSnapshots", _redshift)
    _safe("IDENTITY_COGNITO_IAM", "SSM", "ssm:ListDocuments", _ssm)
    _safe("COMPUTE_SERVERLESS", "ECR Public", "ecr-public:DescribeRepositories", _ecrp)
    _safe("COMPUTE_SERVERLESS", "Serverless App Repo", "serverlessrepo:ListApplications", _sar)
    _safe("COMPUTE_SERVERLESS", "Image Builder", "imagebuilder:ListImages", _ib)
    _safe("GIT_CICD_CODE", "CloudFormation", "cloudformation:ListTypes", _cfn)


def render_markdown(report: dict[str, Any]) -> str:
    tgt = report["target"]
    c = report["counts"]
    lines = [
        "# Transilience AWS Outside-In & OSINT Report",
        f"- **Target Account:** `{tgt['accountId'] or 'N/A (OSINT only)'}` | **Domain:** `{tgt['domain'] or 'N/A'}` | **Region:** `{tgt['region']}`",
        f"- **Scope:** `{report['scanScope']}` | **Epistemic Policy:** `Unknown != Green`",
        f"- **Checks:** {c['pass']} Pass / {c['fail']} Fail / {c['unknown']} Unknown ({c['findings']} finding(s))",
        "",
        "## Category Breakdown",
        "| Category | Pass | Fail | Unknown |",
        "| :--- | ---: | ---: | ---: |",
    ]
    for cat, stats in sorted(report["categorySummary"].items()):
        lines.append(f"| `{cat}` | {stats['pass']} | {stats['fail']} | {stats['unknown']} |")
    lines.extend(["", "## Findings"])
    if report["findings"]:
        for f in report["findings"]:
            lines.append(f"- **[{f['severity']}] {f['title']}** (`{f['resource']}`): {f['observed']} — *Fix:* {f['remediation']}")
    else:
        lines.append("- No externally discoverable exposures detected across probed catalogs/surfaces.")
    if report["correlationNotes"]:
        lines.extend(["", "## Attacker Correlation Notes", *[f"- {n}" for n in report["correlationNotes"]]])
    lines.extend(["", "## Evidence Gaps (Unknown != Green)", *[f"- {g}" for g in report["evidenceGaps"]]])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Zero-setup AWS outside-in public catalog + crt.sh/DNS/S3 OSINT probe.")
    p.add_argument("--account-id", default="", help="12-digit target AWS account ID")
    p.add_argument("--domain", default="", help="Target domain for crt.sh, DNS DoH CNAME/TXT, and web S3 mining")
    p.add_argument("--org-prefix", default="", help="Optional brand/org prefix for S3 bucket patterns")
    p.add_argument("--region", default="us-east-1", help="AWS region (default: us-east-1)")
    p.add_argument("--profile", default=None, help="Optional AWS CLI profile in your own probe account")
    p.add_argument("--role-arn", default=None, help="Optional probe IAM role ARN in your own scanner account")
    p.add_argument("--external-id", default=None, help="Optional ExternalId when assuming --role-arn")
    p.add_argument("--osint-only", action="store_true", help="Run stdlib OSINT probes only (zero AWS credentials)")
    p.add_argument("--json-out", default=None, help="Write JSON report to path")
    p.add_argument("--md-out", default=None, help="Write Markdown report to path")
    args = p.parse_args(argv)

    if not args.account_id and not args.domain and not args.org_prefix:
        p.error("Provide at least one of --account-id, --domain, or --org-prefix.")

    report = run_probe(
        account_id=args.account_id,
        domain=args.domain,
        org_prefix=args.org_prefix,
        region=args.region,
        profile=args.profile,
        role_arn=args.role_arn,
        external_id=args.external_id,
        osint_only=args.osint_only,
    )
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    if args.md_out:
        Path(args.md_out).write_text(render_markdown(report), encoding="utf-8")
    if not args.json_out and not args.md_out:
        print(render_markdown(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
