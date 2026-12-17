"""Optional live mode: read-only AWS inventory (boto3) and Trivy scans of what is actually deployed.

Both write the same files the demo uses, so the engine never knows the difference.
Only point this at an AWS account and hosts you own. Neither path has been run against a
real account in this repo; the demo data covers the engine.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def collect_aws(out_path: Path, region: str, profile: str | None = None) -> None:
    import boto3  # optional dependency
    s = boto3.Session(profile_name=profile, region_name=region)
    ec2, ecs, rds, s3, elb = (s.client(n) for n in ("ec2", "ecs", "rds", "s3", "elbv2"))
    instances = [i for page in ec2.get_paginator("describe_instances").paginate()
                 for r in page["Reservations"] for i in r["Instances"]]
    services = []
    for cluster in ecs.list_clusters()["clusterArns"]:
        arns = ecs.list_services(cluster=cluster)["serviceArns"]
        for svc in (ecs.describe_services(cluster=cluster, services=arns[:10], include=["TAGS"])["services"] if arns else []):
            # The image that is really running: ask the running task, not the task definition's tag.
            tasks = ecs.list_tasks(cluster=cluster, serviceName=svc["serviceName"])["taskArns"]
            image = ""
            if tasks:
                t = ecs.describe_tasks(cluster=cluster, tasks=tasks[:1])["tasks"][0]
                c = t["containers"][0]
                image = c["image"].split("@")[0].split(":")[0] + "@" + c.get("imageDigest", "")
            services.append({"serviceName": svc["serviceName"], "clusterArn": cluster, "serviceArn": svc["serviceArn"],
                             "image": image, "launchType": svc.get("launchType", ""), "tags": svc.get("tags", [])})
    doc = {"collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "account": s.client("sts").get_caller_identity()["Account"], "region": region, "source": "aws",
           "ec2_instances": instances, "ecs_services": services,
           "rds_instances": rds.describe_db_instances()["DBInstances"],
           "s3_buckets": [{"Name": b["Name"]} for b in s3.list_buckets()["Buckets"]],
           "load_balancers": elb.describe_load_balancers()["LoadBalancers"]}
    Path(out_path).write_text(json.dumps(doc, indent=2, default=str) + "\n", newline="\n")


def scan_images(inventory_path: Path, out_dir: Path) -> None:
    """Scan the exact image digest each ECS service runs. Hosts need Trivy run on the host (or via SSM)."""
    trivy = shutil.which("trivy")
    if not trivy:
        raise SystemExit("trivy is not installed: https://trivy.dev")
    ver = json.loads(subprocess.run([trivy, "version", "--format", "json"], capture_output=True, text=True).stdout or "{}")
    db = ver.get("VulnerabilityDB", {}).get("UpdatedAt", "")
    inv = json.loads(Path(inventory_path).read_text())
    out_dir = Path(out_dir)
    (out_dir / "scans").mkdir(parents=True, exist_ok=True)
    index = []
    for s in inv.get("ecs_services", []):
        aid = f"ecs/{s['clusterArn'].rsplit('/', 1)[-1]}/{s['serviceName']}"
        name = aid.replace("/", "_") + ".json"
        p = subprocess.run([trivy, "image", "--quiet", "--list-all-pkgs", "--format", "json",
                            "--output", str(out_dir / "scans" / name), s["image"]], capture_output=True, text=True)
        index.append({"asset_id": aid, "target": s["image"], "exit_code": p.returncode,
                      "error": p.stderr.strip()[-300:] or None, "report": "scans/" + name if p.returncode == 0 else None,
                      "scanner": {"name": "trivy", "version": ver.get("Version", ""), "db_updated_at": db}})
    (out_dir / "scan_index.json").write_text(json.dumps({"scans": index}, indent=2) + "\n", newline="\n")
