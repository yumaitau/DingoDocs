#!/usr/bin/env python3
"""Generates DingoDocs On-Premises (RHEL Podman, VMware Tanzu) & Security Trust Boundary diagrams.

Outputs (each in SVG, 2x high-DPI PNG via rsvg-convert, and editable .drawio XML):
  docs/diagrams/export/dingodocs-onprem-rhel-architecture.{svg,png}
  docs/diagrams/export/dingodocs-onprem-tanzu-architecture.{svg,png}
  docs/diagrams/export/dingodocs-security-trust-boundaries.{svg,png}

Palette: DingoDocs brand (derived from src/app/globals.css):
  Ink #241511, Brand Terracotta #A0371D, Deep Terracotta #77291A,
  Ochre Gold #CD8301, Parchment #FEF9F3, Warm Mist #F8EFE6, Rule #E2D0C3,
  RHEL Crimson #CC0000, Tanzu Blue #1D428A, Teal #0F766E, Eucalyptus #007444.

Usage: python3 docs/diagrams/build_onprem_architecture.py
"""
import base64
import os
import shutil
import subprocess
import sys
from xml.sax.saxutils import escape as xml_escape

HERE = os.path.dirname(os.path.abspath(__file__))
EXPORT = os.path.join(HERE, "export")
LOGO = os.path.normpath(os.path.join(HERE, "..", "..", "public", "brand", "dingodocs-logo-mark.png"))

INK = "#241511"
MUTED = "#5A433B"
BRAND = "#A0371D"
BRAND_DEEP = "#77291A"
OCHRE = "#CD8301"
PAPER = "#FEF9F3"
MIST = "#F8EFE6"
TINT = "#FEF1E9"
RULE = "#E2D0C3"

RHEL_RED = "#B51E23"
RHEL_TINT = "#FDF2F2"
RHEL_BORDER = "#E7B4B6"

TANZU_BLUE = "#1D428A"
TANZU_TINT = "#F1F5FC"
TANZU_BORDER = "#ADC2E8"

TEAL = "#0F766E"
TEAL_TINT = "#EEF8F6"
TEAL_BORDER = "#8ACBC3"
GREEN = "#007444"
GREEN_TINT = "#EEF8F2"

FONT = "DM Sans, Helvetica Neue, Arial, sans-serif"
W = 1600
H = 1040


def data_uri_png(path):
    with open(path, "rb") as f:
        b64 = base64.b64encode(f.read()).decode("ascii")
    return f"data:image/png;base64,{b64}"


def badge_icon(kind, x, y, s=36):
    """Draws clean crisp inline vector symbols for on-prem infrastructure components."""
    cx = x + s / 2
    cy = y + s / 2
    palettes = {
        "rhel": (RHEL_RED, "#FFFFFF", "RHEL"),
        "podman": ("#7C3AED", "#FFFFFF", "POD"),
        "tanzu": (TANZU_BLUE, "#FFFFFF", "TKG"),
        "contour": ("#0284C7", "#FFFFFF", "ENV"),
        "harbor": ("#0F766E", "#FFFFFF", "HBR"),
        "postgres": ("#2563EB", "#FFFFFF", "PG16"),
        "minio": ("#C72C48", "#FFFFFF", "S3"),
        "caddy": ("#059669", "#FFFFFF", "TLS"),
        "ollama": ("#334155", "#FFFFFF", "AI"),
        "pki": (OCHRE, "#FFFFFF", "PKI"),
        "secret": (BRAND, "#FFFFFF", "SEC"),
        "app": (BRAND, "#FFFFFF", "APP"),
        "job": (OCHRE, "#FFFFFF", "JOB"),
        "users": (INK, "#FFFFFF", "USR"),
        "idp": ("#0078D4", "#FFFFFF", "SSO"),
        "siem": (BRAND_DEEP, "#FFFFFF", "LOG"),
        "backup": (GREEN, "#FFFFFF", "BKP"),
        "netpol": (TEAL, "#FFFFFF", "NET"),
        "airgap": ("#475569", "#FFFFFF", "AIR"),
        "shield": (BRAND, "#FFFFFF", "RLS"),
    }
    bg, fg, txt = palettes.get(kind, (INK, "#FFFFFF", "SYS"))
    return (
        f'<rect x="{x:.1f}" y="{y:.1f}" width="{s}" height="{s}" rx="8" fill="{bg}"/>'
        f'<rect x="{x + 2:.1f}" y="{y + 2:.1f}" width="{s - 4}" height="{s - 4}" rx="6" fill="none" stroke="#FFFFFF" stroke-opacity="0.25" stroke-width="1"/>'
        f'<text x="{cx:.1f}" y="{cy + 4:.1f}" text-anchor="middle" font-family="{FONT}" '
        f'font-size="{10 if len(txt) <= 3 else 8.8}" font-weight="700" fill="{fg}">{txt}</text>'
    )


class OnPremBuilder:
    def __init__(self, width=W, height=H):
        self.w = width
        self.h = height
        self.els = []
        self.arrows = []
        self.drawio_nodes = []

    def header(self, title, subtitle, badge):
        self.els.extend([
            f'<rect x="0" y="0" width="{self.w}" height="{self.h}" fill="#FFFFFF"/>',
            f'<rect x="0" y="0" width="{self.w}" height="7" fill="url(#topBand)"/>',
            f'<image x="28" y="18" width="46" height="46" href="{data_uri_png(LOGO)}" preserveAspectRatio="xMidYMid meet"/>',
            f'<rect x="28" y="18" width="46" height="46" rx="9" fill="none" stroke="{RULE}" stroke-width="1"/>',
            f'<text x="86" y="40" font-family="{FONT}" font-size="21" font-weight="700" fill="{INK}">{xml_escape(title)}</text>',
            f'<text x="86" y="60" font-family="{FONT}" font-size="12" fill="{MUTED}">{xml_escape(subtitle)}</text>',
            f'<rect x="{self.w - 278}" y="22" width="250" height="34" rx="7" fill="{TINT}" stroke="{BRAND}" stroke-width="1.2"/>',
            f'<text x="{self.w - 153}" y="43" text-anchor="middle" font-family="{FONT}" font-size="11.5" font-weight="700" fill="{BRAND}">{xml_escape(badge)}</text>',
        ])

    def box(self, x, y, w, h, title="", sub="", fill="#FFFFFF", stroke=RULE,
            title_color=INK, dashed=False, badge=None, rx=10):
        dash = ' stroke-dasharray="6,4"' if dashed else ""
        self.els.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" '
            f'stroke="{stroke}" stroke-width="1.4"{dash}/>'
        )
        if title:
            self.els.append(
                f'<text x="{x + 16}" y="{y + 25}" font-family="{FONT}" font-size="12.5" '
                f'font-weight="700" fill="{title_color}">{xml_escape(title)}</text>'
            )
        if sub:
            self.els.append(
                f'<text x="{x + 16}" y="{y + 41}" font-family="{FONT}" font-size="10.2" '
                f'fill="{MUTED}">{xml_escape(sub)}</text>'
            )
        if badge:
            bw = len(badge) * 5.8 + 16
            self.els.append(
                f'<rect x="{x + w - bw - 12:.1f}" y="{y + 10}" width="{bw:.1f}" height="20" rx="4" '
                f'fill="#FFFFFF" stroke="{stroke}" stroke-width="1"/>'
            )
            self.els.append(
                f'<text x="{x + w - bw / 2 - 12:.1f}" y="{y + 23.5}" text-anchor="middle" '
                f'font-family="{FONT}" font-size="9.5" font-weight="600" fill="{title_color}">{xml_escape(badge)}</text>'
            )

    def card(self, cid, x, y, w, h, kind, title, lines=(), accent=RULE, fill="#FFFFFF", ico_size=36):
        self.els.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{accent}" stroke-width="1.35"/>'
        )
        ix = x + 10
        iy = y + (h - ico_size) / 2
        self.els.append(badge_icon(kind, ix, iy, ico_size))
        tx = ix + ico_size + 10
        n = len(lines)
        if n == 0:
            self.els.append(
                f'<text x="{tx}" y="{y + h / 2 + 4}" font-family="{FONT}" font-size="11.8" font-weight="700" fill="{INK}">{xml_escape(title)}</text>'
            )
        elif n == 1:
            self.els.append(
                f'<text x="{tx}" y="{y + 24}" font-family="{FONT}" font-size="11.8" font-weight="700" fill="{INK}">{xml_escape(title)}</text>'
            )
            self.els.append(
                f'<text x="{tx}" y="{y + 41}" font-family="{FONT}" font-size="10" fill="{MUTED}">{xml_escape(lines[0])}</text>'
            )
        else:
            self.els.append(
                f'<text x="{tx}" y="{y + 21}" font-family="{FONT}" font-size="11.8" font-weight="700" fill="{INK}">{xml_escape(title)}</text>'
            )
            for i, ln in enumerate(lines[:4]):
                self.els.append(
                    f'<text x="{tx}" y="{y + 36 + i * 15}" font-family="{FONT}" font-size="9.8" fill="{MUTED}">{xml_escape(ln)}</text>'
                )
        label_txt = title + ("\n" + "\n".join(lines) if lines else "")
        self.drawio_nodes.append((cid, x, y, w, h, label_txt, fill, accent))

    def arrow(self, pts, colour=MUTED, marker="arrow", dashed=False, num=None, label="", lx=None, ly=None):
        p = " ".join(f"{a},{b}" for a, b in pts)
        dash = ' stroke-dasharray="5,4"' if dashed else ""
        self.arrows.append(
            f'<polyline points="{p}" fill="none" stroke="{colour}" stroke-width="1.75"{dash} marker-end="url(#{marker})"/>'
        )
        if num is not None and label:
            pw = len(label) * 5.7 + 30
            self.arrows.append(
                f'<rect x="{lx - pw / 2:.1f}" y="{ly - 10:.1f}" width="{pw:.1f}" height="20" rx="10" '
                f'fill="#FFFFFF" stroke="{colour}" stroke-width="1.2"/>'
            )
            self.arrows.append(f'<circle cx="{lx - pw / 2 + 10:.1f}" cy="{ly:.1f}" r="7.5" fill="{colour}"/>')
            self.arrows.append(
                f'<text x="{lx - pw / 2 + 10:.1f}" y="{ly + 3.4:.1f}" text-anchor="middle" '
                f'font-family="{FONT}" font-size="9.5" font-weight="700" fill="#FFFFFF">{num}</text>'
            )
            self.arrows.append(
                f'<text x="{lx - pw / 2 + 22:.1f}" y="{ly + 3.5:.1f}" font-family="{FONT}" '
                f'font-size="9.6" font-weight="600" fill="{INK}">{xml_escape(label)}</text>'
            )

    def legend(self, y, h, title, items):
        self.box(28, y, self.w - 56, h, title=title, fill=PAPER, stroke=RULE, title_color=INK, rx=10)
        col_w = (self.w - 100) / 2
        for idx, (num, col, text) in enumerate(items):
            col_i = idx // 3
            row_i = idx % 3
            cx = 54 + col_i * col_w
            cy = y + 54 + row_i * 30
            self.els.append(f'<circle cx="{cx:.1f}" cy="{cy - 4:.1f}" r="9.5" fill="{col}"/>')
            self.els.append(
                f'<text x="{cx:.1f}" y="{cy:.1f}" text-anchor="middle" font-family="{FONT}" '
                f'font-size="10" font-weight="700" fill="#FFFFFF">{num}</text>'
            )
            self.els.append(
                f'<text x="{cx + 16:.1f}" y="{cy:.1f}" font-family="{FONT}" font-size="10.8" fill="{INK}">{xml_escape(text)}</text>'
            )

    def render(self):
        markers = [
            ("arrow", MUTED),
            ("arrowBrand", BRAND),
            ("arrowRhel", RHEL_RED),
            ("arrowTanzu", TANZU_BLUE),
            ("arrowTeal", TEAL),
            ("arrowGreen", GREEN),
            ("arrowOchre", OCHRE),
        ]
        defs = [
            "<defs>",
            '  <linearGradient id="topBand" x1="0%" y1="0%" x2="100%" y2="0%">',
            f'    <stop offset="0%" stop-color="{INK}"/>',
            f'    <stop offset="72%" stop-color="{BRAND}"/>',
            f'    <stop offset="100%" stop-color="{OCHRE}"/>',
            "  </linearGradient>",
        ]
        for mid, col in markers:
            defs.append(
                f'  <marker id="{mid}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto-start-reverse">'
                f'<path d="M 0 1.2 L 9 5 L 0 8.8 z" fill="{col}"/></marker>'
            )
        defs.append("</defs>")
        return "\n".join([
            f'<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" '
            f'width="{self.w}" height="{self.h}" viewBox="0 0 {self.w} {self.h}">',
            *defs,
            *self.els,
            *self.arrows,
            "</svg>",
        ])

    def render_drawio(self, page_name):
        cells = ['<mxCell id="0"/>', '<mxCell id="1" parent="0"/>']
        for cid, x, y, w, h, label, fill, stroke in self.drawio_nodes:
            style = f"rounded=1;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};fontFamily=DM Sans;fontSize=11;align=left;spacingLeft=10;"
            cells.append(
                f'<mxCell id="{xml_escape(cid)}" value="{xml_escape(label)}" style="{style}" vertex="1" parent="1">'
                f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>'
            )
        return (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<mxfile host="DingoDocs" modified="2026-12-10T00:00:00Z" agent="build_onprem_architecture.py" version="24.0.0">\n'
            f'  <diagram id="{xml_escape(page_name)}" name="{xml_escape(page_name)}">\n'
            f'    <mxGraphModel dx="1600" dy="1040" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="{self.w}" pageHeight="{self.h}">\n'
            '      <root>\n        ' + "\n        ".join(cells) + '\n      </root>\n'
            '    </mxGraphModel>\n'
            '  </diagram>\n'
            '</mxfile>\n'
        )


def build_rhel():
    b = OnPremBuilder(W, H)
    b.header(
        "DingoDocs On-Premises Reference Architecture — RHEL 9/10 Rootless Podman & Quadlets",
        "deploy/on-prem/rhel-podman/ · SELinux Enforcing (:Z) · Podman Secrets · Air-Gap & Corporate PKI Ready · Zero Root Daemons",
        "RHEL 9 / 10 Rootless Podman"
    )

    # Lane 1: Corporate Network & Air-Gap Edge
    b.box(28, 86, 250, 770, title="CORPORATE / SOVEREIGN LAN", sub="Clients, Identity & Mail", fill=MIST, stroke=RULE)
    b.card("rhel_users", 44, 146, 218, 92, "users", "Pentest Team & Reviewers",
           ["Browser / CLI / MCP stdio", "TLS 1.2/1.3 corporate HTTPS", "Internal VLAN / VPN only"], accent=BRAND)
    b.card("rhel_portal", 44, 260, 218, 82, "users", "Client Portal Users",
           ["Scoped /portal route group", "Published findings & retests"], accent=RULE)
    b.card("rhel_idp", 44, 364, 218, 96, "idp", "Corporate IdP (OIDC/SAML)",
           ["Red Hat SSO / Keycloak / ADFS", "or Microsoft Entra ID", "Per-Org SAML 2.0 supported"], accent=TANZU_BLUE, fill=TANZU_TINT)
    b.card("rhel_smtp", 44, 482, 218, 84, "pki", "Internal SMTP Relay",
           ["Postfix / Exchange relay", "STARTTLS 587 or internal 25"], accent=RULE)
    b.card("rhel_pki", 44, 588, 218, 92, "pki", "Corporate PKI / CA Trust",
           ["/etc/pki/ca-trust anchors", "update-ca-trust -> container", "NODE_EXTRA_CA_CERTS & Go"], accent=OCHRE)
    b.card("rhel_airgap", 44, 702, 218, 114, "airgap", "Air-Gap OCI Transfer",
           ["skopeo copy -> oci-archive", "SHA-256 verified transfer", "podman load / internal Quay"], accent=MUTED)

    # Lane 2: RHEL 9/10 Host
    b.box(314, 86, 872, 770, title="RHEL 9 / RHEL 10 Server (SELinux: Enforcing · FIPS-ready · firewalld :8443/:443 only)",
          sub="Dedicated non-root service user: dingodocs (loginctl enable-linger) · systemd --user Quadlets (~/.config/containers/systemd/)",
          fill=RHEL_TINT, stroke=RHEL_BORDER, title_color=RHEL_RED, badge="Rootless Podman")

    # Edge / TLS Reverse Proxy
    b.box(334, 144, 832, 110, title="Reverse Proxy Container (dingodocs-caddy.container · firewalld ingress)",
          sub="Terminates Corporate PKI TLS 1.2/1.3 · 110 MiB body size · 180s PDF timeout · HSTS · Forwards X-Request-Id",
          fill="#FFFFFF", stroke=GREEN, title_color=GREEN)
    b.card("rhel_caddy", 352, 196, 420, 48, "caddy", "Caddy TLS Proxy (or RHEL HAProxy / NGINX)",
           ["Binds :8443 (rootless) or :443 via ip_unprivileged_port_start"], accent=GREEN, fill=GREEN_TINT, ico_size=32)
    b.card("rhel_fw", 794, 196, 354, 48, "netpol", "firewalld + SELinux MCS Isolation",
           ["Only 443/8443 open · DB/MinIO never published"], accent=RHEL_RED, ico_size=32)

    # Isolated Podman Bridge Network (28px clean gutters above & below)
    b.box(334, 286, 832, 260, title="Podman Bridge Network (dingodocs.network · 10.89.40.0/24)",
          sub="ReadOnly=true · DropCapability=ALL · NoNewPrivileges=true · tmpfs /tmp & /app/.next/cache · Podman Secrets injected at runtime",
          fill="#FFFFFF", stroke=BRAND, title_color=BRAND_DEEP)
    b.card("rhel_app", 352, 340, 434, 102, "app", "DingoDocs App + Go Job Dispatcher",
           ["dingodocs-app.container (127.0.0.1:3000)",
            "Next.js 16 RSC + Go internal/jobs (delivery & node)",
            "Health: /api/ready · SSRF-guarded egress"], accent=BRAND, fill=TINT, ico_size=40)
    b.card("rhel_mig", 806, 340, 342, 102, "job", "One-Shot Migration Unit",
           ["dingodocs-migrate.container (Type=oneshot)",
            "Exec: node dist/migrate.cjs",
            "Must succeed before app starts"], accent=OCHRE, ico_size=38)
    b.card("rhel_sec", 352, 458, 434, 72, "secret", "Podman Secrets Store (~/.local/share/containers)",
           ["dingodocs_database_url · dingodocs_better_auth_secret",
            "dingodocs_integration_key · dingodocs_minio_* (zero .env secrets)"], accent=BRAND_DEEP, fill=MIST, ico_size=36)
    b.card("rhel_ollama", 806, 458, 342, 72, "ollama", "Optional: Local Ollama AI (Air-Gapped)",
           ["dingodocs-ollama.container (:11434)",
            "CPU or NVIDIA CDI GPU · Zero cloud data egress"], accent=MUTED, ico_size=36)

    # Persistence Containers (y=578 -> 32px clean gutter)
    b.box(334, 578, 832, 258, title="State & Persistence Tier (Host Encrypted XFS/LUKS · SELinux Private Volume Relabelling :Z)",
          sub="Bound exclusively to dingodocs-net · Zero host port publication (no 5432 / 9000 / 9001 on 0.0.0.0)",
          fill="#FFFFFF", stroke=TEAL, title_color=TEAL)
    b.card("rhel_pg", 352, 634, 386, 114, "postgres", "PostgreSQL 16 (dingodocs-postgres.container)",
           ["Volume: ~/dingodocs/data/postgres:Z",
            "pg_isready healthcheck · Role dingodocs_tenant RLS",
            "Can swap for external HA Patroni / RHEL Postgres"], accent=TANZU_BLUE, fill=TANZU_TINT, ico_size=40)
    b.card("rhel_minio", 760, 634, 388, 114, "minio", "MinIO S3, pgsty/silo (dingodocs-minio.container)",
           ["Volume: ~/dingodocs/data/minio:Z",
            "Pinned digest (CVE-2026-156782 patched)",
            "STORAGE_PROVIDER=minio · S3_FORCE_PATH_STYLE=true"], accent=RHEL_RED, fill="#FFFFFF", ico_size=40)
    b.card("rhel_ca_mnt", 352, 764, 796, 56, "pki", "Host System CA Trust Mount (/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem:ro,z)",
           ["Mounted read-only into app & migrate containers -> NODE_EXTRA_CA_CERTS & SSL_CERT_FILE (Node.js + Go worker)"],
           accent=OCHRE, fill=PAPER, ico_size=32)

    # Lane 3: Operations, Backups & SIEM
    b.box(1220, 86, 352, 770, title="OPERATIONS & GOVERNANCE", sub="Host Monitoring, SIEM & Backups", fill=MIST, stroke=RULE)
    b.card("rhel_journal", 1238, 146, 316, 112, "siem", "systemd journald & SIEM Forwarder",
           ["Structured JSON stdout/stderr",
            "rsyslog / Fluent Bit / Vector -> Splunk / QRadar",
            "No passwords, tokens, or raw evidence logged"], accent=BRAND, fill="#FFFFFF", ico_size=40)
    b.card("rhel_verify", 1238, 280, 316, 108, "shield", "Automated Verification (verify-rhel.sh)",
           ["Checks SELinux=Enforcing & active units",
            "Probes /api/health & /api/ready (DB+S3+Jobs)",
            "Verifies dingodocs_tenant RLS & port isolation"], accent=TEAL, fill=TEAL_TINT, ico_size=40)
    b.card("rhel_bkp", 1238, 410, 316, 118, "backup", "Coordinated Backup (systemd.timer)",
           ["backup-rhel.sh: pg_dump -Fc + MinIO tar.gz",
            "Generates SHA256SUMS.txt manifest",
            "Replicate encrypted archive to off-host SAN/NAS"], accent=GREEN, fill=GREEN_TINT, ico_size=40)
    b.card("rhel_clam", 1238, 550, 316, 100, "shield", "Optional Sidecars (On-Prem)",
           ["ClamAV REST (MALWARE_SCAN_URL)",
            "LanguageTool (LANGUAGE_TOOL_URL)",
            "Zero external SaaS dependency"], accent=OCHRE, fill="#FFFFFF", ico_size=38)
    b.card("rhel_ocp", 1238, 672, 316, 144, "rhel", "Scale-Up Path: Red Hat OpenShift",
           ["values-onprem-rhel-openshift.yaml",
            "restricted-v2 SCC (arbitrary UID compatible)",
            "Quay private registry + OpenShift Route",
            "Same container image & schema lifecycle"], accent=RHEL_RED, fill="#FFFFFF", ico_size=40)

    # Arrows
    b.arrow([(262, 192), (296, 192), (296, 220), (352, 220)], colour=BRAND, marker="arrowBrand",
            num="1", label="HTTPS 443", lx=294, ly=174)
    b.arrow([(262, 301), (296, 301), (296, 220)], colour=BRAND, marker="arrowBrand")
    b.arrow([(562, 244), (562, 340)], colour=GREEN, marker="arrowGreen",
            num="2", label="Proxy :3000", lx=562, ly=270)
    b.arrow([(262, 412), (304, 412), (304, 390), (352, 390)], colour=TANZU_BLUE, marker="arrowTanzu",
            dashed=True, num="3", label="OIDC/SAML", lx=296, ly=432)
    b.arrow([(544, 530), (544, 634)], colour=TANZU_BLUE, marker="arrowTanzu",
            num="4", label="PG16 + RLS", lx=544, ly=562)
    b.arrow([(940, 530), (940, 634)], colour=RHEL_RED, marker="arrowRhel",
            num="5", label="S3 :9000", lx=940, ly=562)
    b.arrow([(1166, 390), (1192, 390), (1192, 202), (1238, 202)], colour=BRAND, marker="arrowBrand",
            dashed=True, num="6", label="journald", lx=1198, ly=300)
    b.arrow([(1166, 690), (1198, 690), (1198, 468), (1238, 468)], colour=GREEN, marker="arrowGreen")

    b.legend(876, 144, "RHEL 9/10 Rootless Podman & Air-Gapped Operational Flows", [
        ("1", BRAND, "Internal staff, /portal clients, and scanners reach Caddy/HAProxy over Corporate PKI TLS 1.2/1.3 (firewalld :443/:8443)."),
        ("2", GREEN, "Reverse proxy forwards to read-only rootless dingodocs-app (:3000) with 110 MiB upload cap and 180s PDF timeout."),
        ("3", TANZU_BLUE, "Corporate IdP (Keycloak/ADFS/Entra) authenticates users over OIDC/SAML; RHEL CA trust validates private PKI certs."),
        ("4", TANZU_BLUE, "App & Migration Quadlets talk to PostgreSQL 16 over isolated bridge dingodocs-net; tenant work uses dingodocs_tenant RLS."),
        ("5", RHEL_RED, "Evidence & reports stream to MinIO S3 (pgsty/silo, SELinux :Z volumes) with Podman secret credentials — zero .env secrets."),
        ("6", BRAND, "systemd journald ships structured JSON logs to SIEM; systemd.timer runs coordinated backup-rhel.sh (PG + MinIO + SHA-256)."),
    ])
    return b


def build_tanzu():
    b = OnPremBuilder(W, H)
    b.header(
        "DingoDocs On-Premises Enterprise Architecture — VMware Tanzu (TKG / vSphere with Tanzu)",
        "deploy/on-prem/vmware-tanzu/ + charts/dingodocs/values-onprem-tanzu.yaml · Harbor Registry · Contour HTTPProxy · Antrea NetworkPolicy",
        "VMware Tanzu Kubernetes Grid"
    )

    # Lane 1: Enterprise Datacentre & Air-Gap Services
    b.box(28, 86, 250, 770, title="DATACENTRE & AIR-GAP", sub="Identity, PKI & Delivery", fill=MIST, stroke=RULE)
    b.card("tz_users", 44, 146, 218, 88, "users", "Pentest Teams & Clients",
           ["Corporate HTTPS · /portal", "REST /api/v1 & /api/mcp", "Zero external cloud egress"], accent=BRAND)
    b.card("tz_idp", 44, 256, 218, 96, "idp", "Pinniped / ADFS / Keycloak",
           ["Cluster auth via Pinniped", "App SSO via OIDC / SAML 2.0", "or hybrid Entra ID"], accent=TANZU_BLUE, fill=TANZU_TINT)
    b.card("tz_pki", 44, 374, 218, 94, "pki", "Enterprise PKI / Vault CA",
           ["cert-manager ClusterIssuer", "Auto-renews dingodocs-tls", "corp-ca-bundle ConfigMap"], accent=OCHRE)
    b.card("tz_harbor", 44, 490, 218, 108, "harbor", "VMware Harbor Registry",
           ["harbor.corp.internal/dingodocs", "Trivy CVE scan + image signing", "airgap-bundle.sh (skopeo)"], accent=TEAL, fill=TEAL_TINT)
    b.card("tz_smtp", 44, 620, 218, 84, "pki", "Enterprise SMTP Relay",
           ["relay.corp.internal:587", "STARTTLS corporate CA"], accent=RULE)
    b.card("tz_siem", 44, 726, 218, 90, "siem", "On-Prem SIEM / Aria Logs",
           ["Fluent Bit DaemonSet", "Splunk / QRadar / Sentinel", "Audit + NetworkPolicy logs"], accent=BRAND_DEEP)

    # Lane 2: VMware Tanzu Workload Cluster
    b.box(314, 86, 872, 770, title="VMware Tanzu Workload Cluster (vSphere with Tanzu / TKG · Antrea CNI)",
          sub="Namespace: dingodocs · PodSecurityStandard: restricted (enforce/audit/warn) · Helm release: dingodocs",
          fill=TANZU_TINT, stroke=TANZU_BORDER, title_color=TANZU_BLUE, badge="PSS: restricted")

    # Contour Ingress & cert-manager
    b.box(334, 144, 832, 108, title="Tanzu System Ingress (tanzu-system-ingress · Project Contour + Envoy)",
          sub="HTTPProxy dingodocs · TLS 1.2+ (cert-manager) · 180s PDF timeout · WebSockets · HSTS · Antrea default-deny NetworkPolicy",
          fill="#FFFFFF", stroke=TANZU_BLUE, title_color=TANZU_BLUE)
    b.card("tz_contour", 352, 196, 404, 46, "contour", "Project Contour HTTPProxy (Envoy)",
           ["VirtualHost dingodocs.corp.internal -> dingodocs-web:80"], accent=TANZU_BLUE, fill=TANZU_TINT, ico_size=30)
    b.card("tz_antrea", 776, 196, 372, 46, "netpol", "Antrea NetworkPolicy Enforcement",
           ["Ingress: tanzu-system-ingress · Egress: 5432, 443, 9000, 587"], accent=TEAL, fill=TEAL_TINT, ico_size=30)

    # DingoDocs Workload Namespace (32px clean gutters)
    b.box(334, 284, 832, 276, title="Namespace: dingodocs (Helm values-onprem-tanzu.yaml · HPA 2–4 Replicas · PDB minAvailable: 1)",
          sub="readOnlyRootFilesystem: true · runAsUser: 1001 · drop ALL · harbor-pull-secret · corp-ca-bundle mounted at /etc/ssl/certs/",
          fill="#FFFFFF", stroke=BRAND, title_color=BRAND_DEEP)
    b.card("tz_pod1", 352, 338, 256, 134, "app", "DingoDocs Pod (Host A)",
           ["init: node dist/migrate.cjs",
            "web: Next.js 16 + Go jobs",
            "Probes: /api/health & /ready"], accent=BRAND, fill=TINT, ico_size=36)
    b.card("tz_pod2", 622, 338, 256, 134, "app", "DingoDocs Pod (Host B)",
           ["TopologySpread across ESXi",
            "Zero-downtime rolling update",
            "SKIP LOCKED Go worker pool"], accent=BRAND, fill=TINT, ico_size=36)
    b.card("tz_pod3", 892, 338, 256, 134, "ollama", "Optional: Ollama / ClamAV",
           ["Air-gapped ai-services ns",
            "vSphere GPU / CPU pool",
            "Zero internet egress needed"], accent=MUTED, ico_size=36)
    b.card("tz_cfg", 352, 486, 796, 60, "secret", "ConfigMap (dingodocs-config + corp-ca-bundle) & Secret (dingodocs-runtime-secrets / External Secrets Vault)",
           ["NODE_EXTRA_CA_CERTS & SSL_CERT_FILE trust internal PKI across Node.js and Go worker; secrets synced from HashiCorp Vault / K8s Secret"],
           accent=OCHRE, fill=PAPER, ico_size=34)

    # Storage & Data Services (y=592 -> 32px clean gutter)
    b.box(334, 592, 832, 244, title="vSphere Storage & Data Services Tier (Encrypted vSAN / Enterprise SAN)",
          sub="vSphere CSI Driver · Encrypted Data-at-Rest · TLS 1.2+ in-transit · Coordinated Database + Object Storage Backups",
          fill="#FFFFFF", stroke=TEAL, title_color=TEAL)
    b.card("tz_pg", 352, 648, 392, 108, "postgres", "VMware Tanzu Postgres / External HA PG 16",
           ["Primary + Synchronous Standby (vSphere CSI)",
            "TLS 1.2+ (corporate CA) · dingodocs_tenant RLS",
            "pgBackRest continuous WAL archiving"], accent=TANZU_BLUE, fill=TANZU_TINT, ico_size=40)
    b.card("tz_s3", 764, 648, 384, 108, "minio", "On-Prem S3 (MinIO / Ceph RGW / NetApp)",
           ["STORAGE_PROVIDER=minio · S3_FORCE_PATH_STYLE=true",
            "Bucket versioning + encryption at rest",
            "Alt: vSphere File Service RWX PVC (persistence.enabled)"], accent=RHEL_RED, fill="#FFFFFF", ico_size=40)
    b.card("tz_csi", 352, 770, 796, 52, "tanzu", "vSphere CSI StorageClass (vsphere-block-encrypted / vsphere-file-rwx)",
           ["Backs PostgreSQL PVCs, MinIO/S3 erasure sets, or optional RWX evidence PVC with vSAN encryption"],
           accent=RULE, fill=MIST, ico_size=30)

    # Lane 3: Backup, DR & Lifecycle
    b.box(1220, 86, 352, 770, title="TANZU DATA PROTECTION & OPS", sub="Velero, Air-Gap Upgrades & Audits", fill=MIST, stroke=RULE)
    b.card("tz_velero", 1238, 146, 316, 118, "backup", "Velero + vSphere Plugin",
           ["Scheduled K8s manifest + PVC snapshots",
            "Coordinated with pgBackRest / pg_dump",
            "Off-site immutable S3 backup vault"], accent=GREEN, fill=GREEN_TINT, ico_size=40)
    b.card("tz_verify", 1238, 286, 316, 110, "shield", "Tanzu Verification (verify-tanzu.sh)",
           ["Checks PSS=restricted & ready replicas",
            "Validates Contour HTTPProxy status=valid",
            "Verifies NetworkPolicy & in-pod /api/ready"], accent=TEAL, fill=TEAL_TINT, ico_size=40)
    b.card("tz_prom", 1238, 418, 316, 106, "siem", "Prometheus + Grafana / Tanzu Obs.",
           ["Scrapes pod CPU/mem + /api/ready jobs",
            "Alerts on deadLetter > 0 & pod restarts",
            "OpenTelemetry OTLP collector endpoint"], accent=TANZU_BLUE, fill="#FFFFFF", ico_size=40)
    b.card("tz_upgrade", 1238, 546, 316, 116, "airgap", "Air-Gap Release Promotion",
           ["1. Export OCI bundle via skopeo",
            "2. Scan in Harbor + verify SHA-256",
            "3. Backup DB + S3, then helm upgrade"], accent=OCHRE, fill="#FFFFFF", ico_size=38)
    b.card("tz_dr", 1238, 684, 316, 132, "shield", "Multi-Site vSphere DR",
           ["Warm standby Tanzu cluster in DR site",
            "PostgreSQL WAL replay + S3 bucket replication",
            "RPO <= 15 min · RTO <= 30 min",
            "Quarterly restore drill (Admin SOP-05)"], accent=BRAND, fill="#FFFFFF", ico_size=38)

    # Arrows
    b.arrow([(262, 190), (294, 190), (294, 219), (352, 219)], colour=BRAND, marker="arrowBrand",
            num="1", label="TLS 1.3", lx=294, ly=172)
    b.arrow([(554, 242), (554, 338)], colour=TANZU_BLUE, marker="arrowTanzu",
            num="2", label="HTTPProxy :80", lx=554, ly=268)
    b.arrow([(262, 544), (304, 544), (304, 405), (352, 405)], colour=TEAL, marker="arrowTeal",
            dashed=True, num="3", label="Harbor Pull", lx=294, ly=470)
    b.arrow([(548, 546), (548, 648)], colour=TANZU_BLUE, marker="arrowTanzu",
            num="4", label="PG16 TLS+RLS", lx=548, ly=576)
    b.arrow([(956, 546), (956, 648)], colour=RHEL_RED, marker="arrowRhel",
            num="5", label="S3 HTTPS", lx=956, ly=576)
    b.arrow([(1166, 698), (1196, 698), (1196, 205), (1238, 205)], colour=GREEN, marker="arrowGreen",
            num="6", label="Velero/Bkp", lx=1198, ly=480)

    b.legend(876, 144, "VMware Tanzu Enterprise Deployment & Air-Gap Flows", [
        ("1", BRAND, "Staff, /portal clients, and scanners terminate TLS 1.2/1.3 at Project Contour HTTPProxy (cert-manager corporate CA)."),
        ("2", TANZU_BLUE, "Envoy routes to multi-host DingoDocs pods inside a PSS restricted namespace guarded by Antrea NetworkPolicies."),
        ("3", TEAL, "Nodes pull SHA-256 verified, Trivy-scanned images from private VMware Harbor (populated via airgap-bundle.sh)."),
        ("4", TANZU_BLUE, "initContainer applies Drizzle migrations; web pods query HA Tanzu/external PostgreSQL 16 under dingodocs_tenant RLS."),
        ("5", RHEL_RED, "Evidence & reports stream over corporate-CA HTTPS to on-prem S3 (MinIO/Ceph) or optional vSphere File Service RWX PVC."),
        ("6", GREEN, "Velero + pgBackRest coordinate cluster, DB, and object backups to an off-site vault; Fluent Bit forwards logs to SIEM."),
    ])
    return b


def build_security():
    b = OnPremBuilder(W, 920)
    b.header(
        "DingoDocs Security Trust Boundaries, Multi-Tenant RLS & Egress Controls",
        "Identical security invariants across Azure (ACA / AKS) and On-Premises (RHEL Podman / VMware Tanzu / OpenShift)",
        "Security & Trust Model"
    )

    # 4 vertical trust zones
    zones = [
        (28, 350, "ZONE 1: UNTRUSTED & IDENTITY EDGE", "Staff, Client Portal & Automated Scanners", MIST, RULE, INK),
        (414, 360, "ZONE 2: AUTH & ROUTE BOUNDARY", "WAF, Better Auth 1.7 & Portal Isolation", PAPER, BRAND, BRAND_DEEP),
        (810, 368, "ZONE 3: APPLICATION & GO WORKER", "Next.js 16 RSC + Go Dispatcher (SSRF Guard)", TINT, BRAND, BRAND_DEEP),
        (1214, 358, "ZONE 4: PERSISTENCE & AUDIT", "PostgreSQL RLS + Encrypted Storage + SIEM", TEAL_TINT, TEAL_BORDER, TEAL),
    ]
    for x, w, title, sub, fill, stroke, tc in zones:
        b.box(x, 86, w, 650, title=title, sub=sub, fill=fill, stroke=stroke, title_color=tc)

    # Zone 1
    b.card("sec_staff", 46, 152, 314, 108, "users", "Security Consultants & QA",
           ["Full assessment workflow & peer review",
            "Approves findings & publishes reports",
            "MFA / TOTP + Entra / OIDC / SAML"], accent=BRAND, fill="#FFFFFF")
    b.card("sec_client", 46, 286, 314, 108, "users", "Client Portal Contacts (/portal)",
           ["Strict role boundary — never loads internal UI",
            "Sees published + client-visible records only",
            "Rejected at org-wide /api/v1 endpoints"], accent=OCHRE, fill="#FFFFFF")
    b.card("sec_mcp", 46, 420, 314, 118, "job", "CI Scanners & MCP Agents",
           ["Bearer dd_pat_ / dd_svc_ API keys",
            "29 MCP tools (/api/mcp & stdio)",
            "Hard guardrail: DRAFT findings only",
            "(Refuses approval/publish transitions)"], accent=TANZU_BLUE, fill="#FFFFFF")
    b.card("sec_idp", 46, 564, 314, 146, "idp", "Identity Providers",
           ["Microsoft Entra ID (OIDC PKCE)",
            "Per-Organisation SAML 2.0 plugin",
            "Generic OIDC (Keycloak / ADFS / Okta)",
            "SCIM 2.0 provisioning + revocation"], accent=TEAL, fill="#FFFFFF")

    # Zone 2
    b.card("sec_waf", 432, 152, 324, 114, "caddy", "TLS 1.3 Edge & WAF / Proxy",
           ["Azure App Gateway WAF / Contour / Caddy",
            "110 MiB body cap · HSTS · X-Request-Id",
            "Strips spoofing headers · HTTPS-only cookies"], accent=GREEN, fill="#FFFFFF")
    b.card("sec_auth", 432, 292, 324, 128, "secret", "Better Auth 1.7 Session Layer",
           ["HTTP-only Secure cookies (BETTER_AUTH_SECRET)",
            "Server-side session check on every action",
            "Revoked-session & 2FA lockout guards",
            "SIGN_UP_MODE: invite or closed in prod"], accent=BRAND, fill="#FFFFFF")
    b.card("sec_rbac", 432, 446, 324, 128, "shield", "Authoritative Tenant & RBAC",
           ["resolveActiveOrganisation() checks membership",
            "Active-org cookie is hint only, never authority",
            "requirePermission() on every service call",
            "Portal join: user + contact + grant check"], accent=BRAND_DEEP, fill="#FFFFFF")
    b.card("sec_pdf", 432, 600, 324, 110, "pki", "Report & Upload Sanitisers",
           ["White-label logos: data:image/png|jpeg only",
            "(Drops http(s) URLs -> zero PDF SSRF)",
            "Optional ClamAV scan on evidence upload"], accent=OCHRE, fill="#FFFFFF")

    # Zone 3
    b.card("sec_rsc", 828, 152, 332, 128, "app", "Next.js 16 Monolith (Read-Only FS)",
           ["Non-root UID 1001 · drop ALL capabilities",
            "React Server Components + Server Actions",
            "AES-256-GCM integration secrets encryption",
            "Per-request tenant scope via AsyncLocalStorage"], accent=BRAND, fill="#FFFFFF")
    b.card("sec_go", 828, 306, 332, 134, "job", "Go Background Dispatcher (internal/jobs)",
           ["delivery lane (16 goroutines): webhooks/SMTP",
            "node lane (2 goroutines): PDF/retention/scans",
            "Loopback callback HMAC-authenticated",
            "PostgreSQL FOR UPDATE SKIP LOCKED leases"], accent=OCHRE, fill="#FFFFFF")
    b.card("sec_ssrf", 828, 466, 332, 124, "netpol", "SSRF Connect-Time Egress Guard",
           ["Re-checks resolved IP at TCP connect time",
            "Blocks RFC1918 / link-local / IMDS 169.254.169.254",
            "Refuses HTTP redirects on outbound hooks",
            "Only operator OLLAMA_BASE_URL allows LAN"], accent=RHEL_RED, fill="#FFFFFF")
    b.card("sec_secrets", 828, 616, 332, 94, "secret", "Zero-Static-Key Secret Injection",
           ["Azure: Managed Identity + Key Vault RBAC",
            "On-Prem: Podman Secrets / K8s External Secrets"], accent=TEAL, fill="#FFFFFF")

    # Zone 4
    b.card("sec_rls", 1232, 152, 322, 150, "postgres", "PostgreSQL 16 + Tenant RLS",
           ["Every org table carries organisation_id",
            "withTenant() opens tx + SET LOCAL ROLE",
            "dingodocs_tenant (NOLOGIN NOBYPASSRLS)",
            "TenantScopeEndedError blocks leaked async tx"], accent=TANZU_BLUE, fill="#FFFFFF")
    b.card("sec_obj", 1232, 326, 322, 146, "minio", "Encrypted Object Storage (Blob / S3)",
           ["Azure Blob (User Delegation SAS) or S3/MinIO",
            "Presigned URLs clamped 30–900s, attachment",
            "PDF/HTML/SVG forced application/octet-stream",
            "destroy() purges every object version/snapshot"], accent=RHEL_RED, fill="#FFFFFF")
    b.card("sec_audit", 1232, 496, 322, 114, "siem", "Redacted Audit Log & SIEM / Sentinel",
           ["Immutable audit_events table per organisation",
            "Secrets/tokens/evidence redacted before log",
            "Forwarded to Sentinel / Splunk / SIEM webhook"], accent=BRAND, fill="#FFFFFF")
    b.card("sec_bkp", 1232, 634, 322, 76, "backup", "Coordinated Encrypted Backups",
           ["PostgreSQL dump + Storage manifest + SHA-256"], accent=GREEN, fill="#FFFFFF")

    # Cross-zone arrows
    b.arrow([(360, 206), (432, 206)], colour=BRAND, marker="arrowBrand")
    b.arrow([(360, 340), (396, 340), (396, 224), (432, 224)], colour=OCHRE, marker="arrowOchre")
    b.arrow([(360, 478), (402, 478), (402, 356), (432, 356)], colour=TANZU_BLUE, marker="arrowTanzu")
    b.arrow([(360, 620), (408, 620), (408, 384), (432, 384)], colour=TEAL, marker="arrowTeal", dashed=True)

    b.arrow([(756, 208), (828, 208)], colour=BRAND, marker="arrowBrand")
    b.arrow([(756, 356), (792, 356), (792, 228), (828, 228)], colour=BRAND, marker="arrowBrand")
    b.arrow([(756, 510), (798, 510), (798, 250), (828, 250)], colour=BRAND_DEEP, marker="arrowBrand")

    b.arrow([(1160, 214), (1232, 214)], colour=TANZU_BLUE, marker="arrowTanzu")
    b.arrow([(1160, 240), (1196, 240), (1196, 398), (1232, 398)], colour=RHEL_RED, marker="arrowRhel")
    b.arrow([(1160, 372), (1188, 372), (1188, 240), (1232, 240)], colour=OCHRE, marker="arrowOchre")
    b.arrow([(1160, 528), (1196, 528), (1196, 552), (1232, 552)], colour=BRAND, marker="arrowBrand", dashed=True)

    b.legend(756, 144, "Core Security Invariants Verified Across Every Deployment Target", [
        ("1", BRAND, "Defense-in-Depth Multi-Tenancy: application predicates + PostgreSQL RLS (SET LOCAL ROLE dingodocs_tenant) on every tenant query."),
        ("2", OCHRE, "Human-in-the-Loop AI & Scanner Guardrail: MCP and scanner imports author draft findings only; approval/publish is blocked for API keys."),
        ("3", RHEL_RED, "Zero Bucket XSS: presigned Azure SAS / S3 URLs force attachment disposition and application/octet-stream for active types (PDF/HTML/SVG)."),
        ("4", TEAL, "Zero Static Cloud Keys: Azure ACA and AKS use Managed Identity / Workload Identity; RHEL uses Podman Secrets; Tanzu uses K8s/Vault Secrets."),
        ("5", TANZU_BLUE, "SSRF & Egress Hardening: outbound webhooks and notifications re-validate resolved IPs at connect time and refuse redirects."),
        ("6", GREEN, "Cryptographic Disposal & Audit: destroy() removes every object version/snapshot; audit events redact secrets and forward to SIEM/Sentinel."),
    ])
    return b


def write_diagram(builder, stem):
    os.makedirs(EXPORT, exist_ok=True)
    svg_path = os.path.join(EXPORT, f"{stem}.svg")
    png_path = os.path.join(EXPORT, f"{stem}.png")
    drawio_path = os.path.join(HERE, f"{stem}.drawio")

    with open(svg_path, "w", encoding="utf-8") as f:
        f.write(builder.render())
    with open(drawio_path, "w", encoding="utf-8") as f:
        f.write(builder.render_drawio(stem))

    rsvg = shutil.which("rsvg-convert")
    if not rsvg:
        sys.exit("rsvg-convert is required to render high-DPI PNGs")
    subprocess.run([rsvg, "-z", "2", "-o", png_path, svg_path], check=True)
    print(f"Wrote {svg_path}")
    print(f"Wrote {png_path}")
    print(f"Wrote {drawio_path}")


def main():
    write_diagram(build_rhel(), "dingodocs-onprem-rhel-architecture")
    write_diagram(build_tanzu(), "dingodocs-onprem-tanzu-architecture")
    write_diagram(build_security(), "dingodocs-security-trust-boundaries")


if __name__ == "__main__":
    main()
