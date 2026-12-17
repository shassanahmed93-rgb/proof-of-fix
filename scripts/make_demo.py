"""Generate the fictional three-day demo: AWS inventory snapshots and Trivy-format scan reports.

Everything here is invented. The account is AWS's documentation example account
(123456789012), and every CVE uses year 0000 so it can never match a real one.
Run: python scripts/make_demo.py
"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / "data" / "demo"
ACCT, REGION = "123456789012", "us-east-1"
ECR = f"{ACCT}.dkr.ecr.{REGION}.amazonaws.com"
TRIVY = {"name": "trivy", "version": "0.58.1"}


def ec2(iid, name, ip, os_name, func, owner, state="running", public=None):
    d = {"InstanceId": iid, "PrivateIpAddress": ip, "PrivateDnsName": f"ip-{ip.replace('.', '-')}.ec2.internal",
         "ImageId": "ami-0demo" + iid[-4:], "PlatformDetails": "Linux/UNIX", "State": {"Name": state},
         "Placement": {"AvailabilityZone": REGION + "a"}, "VpcId": "vpc-0demo0001", "SubnetId": "subnet-0demoapp1",
         "Tags": [{"Key": "Name", "Value": name}, {"Key": "OS", "Value": os_name},
                  {"Key": "Function", "Value": func}, {"Key": "Owner", "Value": owner},
                  {"Key": "Baseline", "Value": "CIS Level 1 " + os_name}]}
    if public:
        d["PublicIpAddress"] = public
    return d


def svc(name, repo, digest, func, owner):
    return {"serviceName": name, "clusterArn": f"arn:aws:ecs:{REGION}:{ACCT}:cluster/acme-prod",
            "serviceArn": f"arn:aws:ecs:{REGION}:{ACCT}:service/acme-prod/{name}",
            "image": f"{ECR}/{repo}@sha256:{digest}", "launchType": "FARGATE",
            "tags": [{"key": "Function", "value": func}, {"key": "Owner", "value": owner}]}


def inventory(day, ec2s, svcs):
    return {"collected_at": f"{day}T06:00:00Z", "account": ACCT, "region": REGION, "source": "demo snapshot",
            "ec2_instances": ec2s, "ecs_services": svcs,
            "rds_instances": [{"DBInstanceIdentifier": "acme-prod-db", "Engine": "postgres", "EngineVersion": "16.4",
                               "Endpoint": {"Address": "acme-prod-db.cdemo.us-east-1.rds.amazonaws.com"},
                               "PubliclyAccessible": False, "DBInstanceArn": f"arn:aws:rds:{REGION}:{ACCT}:db:acme-prod-db",
                               "TagList": [{"Key": "Function", "Value": "Primary database"}, {"Key": "Owner", "Value": "Priya Nair"}]}],
            "s3_buckets": [{"Name": "acme-prod-uploads", "Tags": [{"Key": "Function", "Value": "Customer uploads"}, {"Key": "Owner", "Value": "Priya Nair"}]}],
            "load_balancers": [{"LoadBalancerName": "acme-prod-alb", "DNSName": "acme-prod-alb-0demo.us-east-1.elb.amazonaws.com",
                                "Scheme": "internet-facing", "LoadBalancerArn": f"arn:aws:elasticloadbalancing:{REGION}:{ACCT}:loadbalancer/app/acme-prod-alb/0demo"}]}


def vuln(cve, pkg, inst, fixed, sev, title):
    return {"VulnerabilityID": cve, "PkgName": pkg, "InstalledVersion": inst, "FixedVersion": fixed,
            "Severity": sev, "Title": title, "PrimaryURL": f"https://example.invalid/advisories/{cve}"}


def report(day, artifact, kind, os_family, os_name, pkgs, vulns, digest=None, cls="os-pkgs"):
    meta = {"OS": {"Family": os_family, "Name": os_name}}
    if digest:
        meta["RepoDigests"] = [artifact.split("@")[0] + "@sha256:" + digest]
    return {"SchemaVersion": 2, "CreatedAt": f"{day}T06:20:00Z", "ArtifactName": artifact, "ArtifactType": kind,
            "Metadata": meta,
            "Results": [{"Target": f"{artifact} ({os_family} {os_name})", "Class": cls, "Type": os_family,
                         "Packages": [{"Name": n, "Version": v} for n, v in sorted(pkgs.items())],
                         "Vulnerabilities": vulns}]}


def write_day(day, inv, scans):
    d = ROOT / day
    (d / "scans").mkdir(parents=True, exist_ok=True)
    (d / "aws_inventory.json").write_text(json.dumps(inv, indent=2) + "\n", newline="\n")
    index = []
    for s in scans:
        entry = {k: s[k] for k in ("asset_id", "target", "exit_code")}
        entry["scanner"] = dict(TRIVY, db_updated_at=s.get("db", f"{day}T00:10:00Z"))
        entry["error"] = s.get("error")
        entry["report"] = None
        if s.get("report"):
            name = s["asset_id"].replace("/", "_").replace(":", "_") + ".json"
            (d / "scans" / name).write_text(json.dumps(s["report"], indent=2) + "\n", newline="\n")
            entry["report"] = "scans/" + name
        index.append(entry)
    (d / "scan_index.json").write_text(json.dumps({"scans": index}, indent=2) + "\n", newline="\n")


# ---- package sets ---------------------------------------------------------
WEB1 = {"openssl": "3.0.13-1~deb12u1", "zlib1g": "1:1.2.13.dfsg-1", "nginx": "1.24.0-2", "libc6": "2.36-9+deb12u7"}
WEB2 = dict(WEB1, openssl="3.0.15-1~deb12u1")
API1 = {"libcurl4": "7.88.1-10+deb12u5", "python3.11": "3.11.2-6", "libc6": "2.36-9+deb12u7", "zlib1g": "1:1.2.13.dfsg-1"}
API3 = dict(API1, libcurl4="7.88.1-10+deb12u8")
WRK = {"musl": "1.2.4-r2", "busybox": "1.36.1-r15", "ca-certificates": "20240226-r0"}
UBU = {"openssh-server": "1:8.9p1-3ubuntu0.10", "sudo": "1.9.9-1ubuntu2.4", "libc6": "2.35-0ubuntu3.8", "bash": "5.1-6ubuntu1.1"}
UBU_FIXED = dict(UBU, **{"openssh-server": "1:8.9p1-3ubuntu0.11"})
AL = {"kernel": "6.1.112-122.189.amzn2023", "libxml2": "2.10.4-1.amzn2023.0.6", "openssh": "8.7p1-8.amzn2023.0.11"}

V_OPENSSL = vuln("CVE-0000-1001", "openssl", "3.0.13-1~deb12u1", "3.0.15-1~deb12u1", "HIGH", "openssl: crafted certificate causes excessive memory use")
V_ZLIB = vuln("CVE-0000-1002", "zlib1g", "1:1.2.13.dfsg-1", "", "MEDIUM", "zlib: heap overread in inflateGetHeader")
V_CURL = vuln("CVE-0000-1003", "libcurl4", "7.88.1-10+deb12u5", "7.88.1-10+deb12u8", "CRITICAL", "curl: SOCKS5 heap overflow")
V_CURL2 = vuln("CVE-0000-1004", "python3.11", "3.11.2-6", "3.11.2-6+deb12u1", "MEDIUM", "python: tarfile path traversal")
V_MUSL = vuln("CVE-0000-1005", "musl", "1.2.4-r2", "1.2.4-r3", "LOW", "musl: iconv out-of-bounds write")
V_SSH = lambda v="1:8.9p1-3ubuntu0.10": vuln("CVE-0000-1006", "openssh-server", v, "1:8.9p1-3ubuntu0.11", "HIGH", "openssh: race condition in signal handler")
V_SUDO = vuln("CVE-0000-1007", "sudo", "1.9.9-1ubuntu2.4", "1.9.9-1ubuntu2.5", "MEDIUM", "sudo: host option bypass")
V_KERN = vuln("CVE-0000-1008", "kernel", "6.1.112-122.189.amzn2023", "6.1.115-126.197.amzn2023", "MEDIUM", "kernel: use-after-free in netfilter")
V_XML = vuln("CVE-0000-1009", "libxml2", "2.10.4-1.amzn2023.0.6", "2.10.4-1.amzn2023.0.7", "HIGH", "libxml2: XXE in xmllint")
V_BUSY = vuln("CVE-0000-1010", "busybox", "1.36.1-r15", "1.36.1-r16", "MEDIUM", "busybox: awk heap overflow")

HOSTS = lambda: [ec2("i-0demo00000000001", "bastion-01", "10.0.1.10", "Amazon Linux 2023", "SSH bastion", "Sam Okafor", public="203.0.113.10"),
                 ec2("i-0demo00000000002", "app-host-01", "10.0.2.21", "Ubuntu 22.04", "Legacy app host", "Sam Okafor"),
                 ec2("i-0demo00000000003", "app-host-02", "10.0.2.22", "Ubuntu 22.04", "Legacy app host", "Sam Okafor")]


def main():
    # Day 1: baseline. Everything scans cleanly; findings open.
    d = "2026-12-14"
    write_day(d, inventory(d, HOSTS(), [svc("web", "acme-web", "a1" * 32, "Public website", "Lena Fischer"),
                                         svc("api", "acme-api", "b1" * 32, "Customer API", "Lena Fischer"),
                                         svc("worker", "acme-worker", "c1" * 32, "Background jobs", "Lena Fischer")]), [
        {"asset_id": "i-0demo00000000001", "target": "i-0demo00000000001", "exit_code": 0,
         "report": report(d, "i-0demo00000000001", "vm", "amazon", "2023", AL, [V_KERN, V_XML])},
        {"asset_id": "i-0demo00000000002", "target": "i-0demo00000000002", "exit_code": 0,
         "report": report(d, "i-0demo00000000002", "vm", "ubuntu", "22.04", UBU, [V_SSH(), V_SUDO])},
        {"asset_id": "i-0demo00000000003", "target": "i-0demo00000000003", "exit_code": 0,
         "report": report(d, "i-0demo00000000003", "vm", "ubuntu", "22.04", UBU, [V_SSH()])},
        {"asset_id": "ecs/acme-prod/web", "target": f"{ECR}/acme-web@sha256:" + "a1" * 32, "exit_code": 0,
         "report": report(d, f"{ECR}/acme-web@sha256:" + "a1" * 32, "container_image", "debian", "12.5", WEB1, [V_OPENSSL, V_ZLIB], "a1" * 32)},
        {"asset_id": "ecs/acme-prod/api", "target": f"{ECR}/acme-api@sha256:" + "b1" * 32, "exit_code": 0,
         "report": report(d, f"{ECR}/acme-api@sha256:" + "b1" * 32, "container_image", "debian", "12.5", API1, [V_CURL, V_CURL2], "b1" * 32)},
        {"asset_id": "ecs/acme-prod/worker", "target": f"{ECR}/acme-worker@sha256:" + "c1" * 32, "exit_code": 0,
         "report": report(d, f"{ECR}/acme-worker@sha256:" + "c1" * 32, "container_image", "alpine", "3.19.1", WRK, [V_MUSL], "c1" * 32)},
    ])

    # Day 2: web really fixed openssl and redeployed. Everything else is a trap for a naive pipeline:
    #  - api: CI scanned the freshly built image b3 (fixed), but production still runs b1.
    #  - app-host-02: SSM session timed out, no report.
    #  - app-host-01: sudo finding vanished, but sudo was never upgraded (scanner DB withdrew the advisory).
    #  - batch-01: a new instance appeared and nobody scanned it.
    d = "2026-12-15"
    hosts = HOSTS() + [ec2("i-0demo00000000004", "batch-01", "10.0.2.40", "Ubuntu 22.04", "Nightly batch", "Sam Okafor")]
    write_day(d, inventory(d, hosts, [svc("web", "acme-web", "a2" * 32, "Public website", "Lena Fischer"),
                                      svc("api", "acme-api", "b1" * 32, "Customer API", "Lena Fischer"),
                                      svc("worker", "acme-worker", "c1" * 32, "Background jobs", "Lena Fischer")]), [
        {"asset_id": "i-0demo00000000001", "target": "i-0demo00000000001", "exit_code": 0,
         "report": report(d, "i-0demo00000000001", "vm", "amazon", "2023", AL, [V_KERN, V_XML])},
        {"asset_id": "i-0demo00000000002", "target": "i-0demo00000000002", "exit_code": 0,
         "report": report(d, "i-0demo00000000002", "vm", "ubuntu", "22.04", UBU, [V_SSH()])},
        {"asset_id": "i-0demo00000000003", "target": "i-0demo00000000003", "exit_code": 1,
         "error": "SSM command timed out after 600s; no report written"},
        {"asset_id": "ecs/acme-prod/web", "target": f"{ECR}/acme-web@sha256:" + "a2" * 32, "exit_code": 0,
         "report": report(d, f"{ECR}/acme-web@sha256:" + "a2" * 32, "container_image", "debian", "12.5", WEB2, [V_ZLIB], "a2" * 32)},
        {"asset_id": "ecs/acme-prod/api", "target": f"{ECR}/acme-api:latest", "exit_code": 0,
         "report": report(d, f"{ECR}/acme-api@sha256:" + "b3" * 32, "container_image", "debian", "12.5", API3, [V_CURL2], "b3" * 32)},
        {"asset_id": "ecs/acme-prod/worker", "target": f"{ECR}/acme-worker@sha256:" + "c1" * 32, "exit_code": 0,
         "report": report(d, f"{ECR}/acme-worker@sha256:" + "c1" * 32, "container_image", "alpine", "3.19.1", WRK, [V_MUSL, V_BUSY], "c1" * 32)},
    ])

    # Day 3: the real fixes land. host-02 scans again with openssh upgraded, api deploys b3,
    # batch-01 is terminated.
    d = "2026-12-16"
    hosts = HOSTS() + [ec2("i-0demo00000000004", "batch-01", "10.0.2.40", "Ubuntu 22.04", "Nightly batch", "Sam Okafor", state="terminated")]
    write_day(d, inventory(d, hosts, [svc("web", "acme-web", "a2" * 32, "Public website", "Lena Fischer"),
                                      svc("api", "acme-api", "b3" * 32, "Customer API", "Lena Fischer"),
                                      svc("worker", "acme-worker", "c1" * 32, "Background jobs", "Lena Fischer")]), [
        {"asset_id": "i-0demo00000000001", "target": "i-0demo00000000001", "exit_code": 0,
         "report": report(d, "i-0demo00000000001", "vm", "amazon", "2023", AL, [V_KERN, V_XML])},
        {"asset_id": "i-0demo00000000002", "target": "i-0demo00000000002", "exit_code": 0,
         "report": report(d, "i-0demo00000000002", "vm", "ubuntu", "22.04", UBU, [V_SSH()])},
        {"asset_id": "i-0demo00000000003", "target": "i-0demo00000000003", "exit_code": 0,
         "report": report(d, "i-0demo00000000003", "vm", "ubuntu", "22.04", UBU_FIXED, [])},
        {"asset_id": "ecs/acme-prod/web", "target": f"{ECR}/acme-web@sha256:" + "a2" * 32, "exit_code": 0,
         "report": report(d, f"{ECR}/acme-web@sha256:" + "a2" * 32, "container_image", "debian", "12.5", WEB2, [V_ZLIB], "a2" * 32)},
        {"asset_id": "ecs/acme-prod/api", "target": f"{ECR}/acme-api@sha256:" + "b3" * 32, "exit_code": 0,
         "report": report(d, f"{ECR}/acme-api@sha256:" + "b3" * 32, "container_image", "debian", "12.5", API3, [V_CURL2], "b3" * 32)},
        {"asset_id": "ecs/acme-prod/worker", "target": f"{ECR}/acme-worker@sha256:" + "c1" * 32, "exit_code": 0,
         "db": "2026-12-12T00:10:00Z",
         "report": report(d, f"{ECR}/acme-worker@sha256:" + "c1" * 32, "container_image", "alpine", "3.19.1", WRK, [V_MUSL], "c1" * 32)},
    ])
    print("demo data written to", ROOT)


if __name__ == "__main__":
    main()
