#!/usr/bin/env python3
"""Builds the DingoDocs operational and deployment manuals as branded PDF and editable Word files.

Sources live in docs/admin/ and remain clean, readable Markdown on GitHub (hand-numbered headings,
document control table, and contents list). This script prepares each file for tools/docs/build-doc.sh:
the title moves to the cover, hand-written document control and contents are converted to template
metadata and generated TOC, hand-typed heading numbers are stripped (the builder numbers them),
relative image paths resolve cleanly from docs/design/, and headings shift up one level.

Usage: python3 tools/docs/build-admin-docs.py
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BUILD = os.path.join(REPO, "tools", "docs", "build-doc.sh")

DOCS = [
    ("deployment-prerequisites.md", "DingoDocs-Deployment-Prerequisites", "Deployment Prerequisites",
     "Licences, RBAC roles, workstation tooling, sizing matrix, network allowlists, and pre-flight checklists for Azure and On-Premises"),
    ("azure-deployment-guide.md", "DingoDocs-Azure-Deployment-Guide", "Azure Deployment Guide",
     "Deploy, configure, harden, verify, and operate DingoDocs on Azure Container Apps (Bicep) and Azure Kubernetes Service (Helm)"),
    ("on-prem-deployment-guide.md", "DingoDocs-On-Prem-Deployment-Guide", "On-Premises Deployment Guide",
     "Deploy and harden DingoDocs on RHEL 9/10 Rootless Podman Quadlets, VMware Tanzu (TKG/vSphere), OpenShift, and Air-Gapped Linux"),
    ("admin-sops.md", "DingoDocs-Admin-SOPs", "Administrator SOPs",
     "Standard operating procedures for DingoDocs platform administrators across Azure and On-Premises environments"),
]


def control_table(lines):
    rows, inside = [], False
    for line in lines:
        if line.startswith("## Document control"):
            inside = True
            continue
        if inside and line.startswith("## "):
            break
        if inside and line.startswith("|") and not line.startswith("|---") and "Item" not in line:
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) >= 2:
                rows.append((cells[0], cells[1]))
    return rows


def convert(text):
    lines = text.splitlines()
    title = lines[0].lstrip("# ").strip()
    rows = control_table(lines)
    body, skip = [], False
    for line in lines[1:]:
        if line.startswith("## Document control") or line.startswith("## Contents"):
            skip = True
            continue
        if skip and line.startswith("## "):
            skip = False
        if skip:
            continue
        body.append(line)

    out, fenced = [], False
    for line in body:
        if line.lstrip().startswith("```"):
            fenced = not fenced
        if not fenced:
            m = re.match(r"^(#{2,6})\s+(?:\d+(?:\.\d+)*\.?\s+)?(.*)$", line)
            if m:
                line = "#" * (len(m.group(1)) - 1) + " " + m.group(2)
            # Keep link text for relative repo links that do not resolve in Word; keep external URLs and figure images.
            line = re.sub(r"(?<!\!)\[([^\]]+)\]\((?!https?://)(?!#)[^)]*\)", r"\1", line)
            line = re.sub(r"(?<!\!)\[([^\]]+)\]\(#[^)]*\)", r"\1", line)
            # Convert docs/admin/ relative image paths (../diagrams/...) to work from docs/design/
            line = line.replace("](../diagrams/", "](../diagrams/")
        out.append(line)
    first = next((i for i, l in enumerate(out) if l.startswith("# ")), len(out))
    intro = "\n".join(out[:first]).strip()
    rest = "\n".join(out[first:])
    md = (f"# About this document {{.unnumbered}}\n\n{intro}\n\n" if intro else "") + rest + "\n"
    return title, rows, md


def metadata(title, kicker, note, rows):
    version = next((v for k, v in rows if k == "Version"), "1.0")
    date = next((v for k, v in rows if k == "Date"), "10-12-2026")
    table = "\n".join(f"  | {k} | {v} |" for k, v in rows)
    return f'''title: "{title}"
running-title: "{title}"
kicker: "{kicker}"
subtitle: "Security Assessment Delivery Workspace"
note: "{note}"
version: "{version}"
date: "{date}"
status: "Published"
lang: en-AU
toc-title: Contents
control: |
  ## Document control

  | Item | Value |
  |---|---|
{table}
  | Source | `docs/admin/` in the DingoDocs repository; rebuilt with `tools/docs/build-all.sh` |

  Commands, environment variables, Bicep parameters, Helm values, Quadlet units, and expected outputs match the DingoDocs repository at this version.
'''


def main():
    for source, name, kicker, note in DOCS:
        src_path = os.path.join(REPO, "docs", "admin", source)
        if not os.path.exists(src_path):
            sys.exit(f"Missing source file: {src_path}")
        with open(src_path, encoding="utf-8") as f:
            title, rows, md = convert(f.read())
        work = tempfile.mkdtemp(prefix="dingodocs-admin-")
        try:
            with open(os.path.join(work, "01-body.md"), "w", encoding="utf-8") as f:
                f.write(md)
            with open(os.path.join(work, "metadata.yaml"), "w", encoding="utf-8") as f:
                f.write(metadata(title, kicker, note, rows))
            result = subprocess.run([BUILD, work, name], cwd=REPO, capture_output=True, text=True)
            noise = [l for l in result.stderr.splitlines() if "word-break" not in l and l.strip()]
            if result.returncode != 0:
                sys.stderr.write("\n".join(noise) + "\n")
                sys.exit(result.returncode)
            print(result.stdout.strip())
        finally:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
