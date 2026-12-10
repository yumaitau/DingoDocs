#!/usr/bin/env python3
"""Generates DingoDocs Azure Solution Architecture diagrams using official Microsoft Azure Icons (V25).

Outputs:
  docs/diagrams/export/dingodocs-azure-aca-architecture.svg
  docs/diagrams/export/dingodocs-azure-aca-architecture.png   (2x high-DPI PNG via rsvg-convert)
  docs/diagrams/dingodocs-azure-aca-architecture.drawio       (editable draw.io XML)
  docs/diagrams/export/dingodocs-azure-aks-architecture.svg
  docs/diagrams/export/dingodocs-azure-aks-architecture.png   (2x high-DPI PNG via rsvg-convert)
  docs/diagrams/dingodocs-azure-aks-architecture.drawio       (editable draw.io XML)

Palette:
  DingoDocs brand (derived from src/app/globals.css):
    Ink #241511, Brand Terracotta #A0371D, Deep Terracotta #77291A,
    Ochre Gold #CD8301, Parchment #FEF9F3, Warm Mist #F8EFE6, Rule #E2D0C3
  Microsoft Azure accents:
    Azure Blue #0078D4, Azure Deep #005A9E, Private Link Teal #0F766E, Subnet Sky #EFF6FC

Usage: python3 docs/diagrams/build_azure_architecture.py
"""
import base64
import os
import shutil
import subprocess
import sys
from xml.sax.saxutils import escape as xml_escape

HERE = os.path.dirname(os.path.abspath(__file__))
ICONS = os.path.join(HERE, "azure-icons")
EXPORT = os.path.join(HERE, "export")
LOGO = os.path.normpath(os.path.join(HERE, "..", "..", "public", "brand", "dingodocs-logo-mark.png"))

# DingoDocs Brand Palette + Azure Structural Accents
INK = "#241511"
MUTED = "#5A433B"
BRAND = "#A0371D"
BRAND_DEEP = "#77291A"
OCHRE = "#CD8301"
PAPER = "#FEF9F3"
MIST = "#F8EFE6"
TINT = "#FEF1E9"
RULE = "#E2D0C3"

AZURE_BLUE = "#0078D4"
AZURE_DEEP = "#005A9E"
AZURE_TINT = "#F0F7FD"
AZURE_BORDER = "#99C9EE"
VNET_FILL = "#F5FAFE"
TEAL = "#0F766E"
TEAL_TINT = "#EEF8F6"
TEAL_BORDER = "#8ACBC3"
GREEN = "#007444"

FONT = "DM Sans, Helvetica Neue, Arial, sans-serif"
W = 1600
H = 1040


def data_uri_svg(name):
    path = os.path.join(ICONS, name)
    with open(path, "rb") as f:
        b64 = base64.b64encode(f.read()).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"


def data_uri_png(path):
    with open(path, "rb") as f:
        b64 = base64.b64encode(f.read()).decode("ascii")
    return f"data:image/png;base64,{b64}"


class SvgBuilder:
    def __init__(self, width=W, height=H):
        self.w = width
        self.h = height
        self.els = []
        self.arrows = []
        self.drawio_nodes = []
        self.drawio_edges = []

    def header(self, title, subtitle, badge):
        self.els.extend([
            f'<rect x="0" y="0" width="{self.w}" height="{self.h}" fill="#FFFFFF"/>',
            f'<rect x="0" y="0" width="{self.w}" height="7" fill="url(#topBand)"/>',
            f'<image x="28" y="18" width="46" height="46" href="{data_uri_png(LOGO)}" preserveAspectRatio="xMidYMid meet"/>',
            f'<rect x="28" y="18" width="46" height="46" rx="9" fill="none" stroke="{RULE}" stroke-width="1"/>',
            f'<text x="86" y="40" font-family="{FONT}" font-size="21" font-weight="700" fill="{INK}">{xml_escape(title)}</text>',
            f'<text x="86" y="60" font-family="{FONT}" font-size="12" fill="{MUTED}">{xml_escape(subtitle)}</text>',
            f'<rect x="{self.w - 266}" y="22" width="238" height="34" rx="7" fill="{TINT}" stroke="{BRAND}" stroke-width="1.2"/>',
            f'<text x="{self.w - 147}" y="43" text-anchor="middle" font-family="{FONT}" font-size="11.5" font-weight="700" fill="{BRAND}">{xml_escape(badge)}</text>',
        ])

    def icon(self, name, x, y, size=36):
        self.els.append(
            f'<image x="{x:.1f}" y="{y:.1f}" width="{size}" height="{size}" '
            f'href="{data_uri_svg(name)}" preserveAspectRatio="xMidYMid meet"/>'
        )

    def box(self, x, y, w, h, title="", sub="", fill="#FFFFFF", stroke=RULE,
            title_color=INK, dashed=False, ico=None, rx=10, badge=None):
        dash = ' stroke-dasharray="6,4"' if dashed else ""
        self.els.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}" '
            f'stroke="{stroke}" stroke-width="1.4"{dash}/>'
        )
        tx = x + 14
        if ico:
            self.icon(ico, x + 12, y + 10, 24)
            tx = x + 42
        if title:
            self.els.append(
                f'<text x="{tx}" y="{y + 26}" font-family="{FONT}" font-size="12.5" '
                f'font-weight="700" fill="{title_color}">{xml_escape(title)}</text>'
            )
        if sub:
            self.els.append(
                f'<text x="{tx}" y="{y + 42}" font-family="{FONT}" font-size="10.2" '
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

    def card(self, cid, x, y, w, h, ico, title, lines=(), accent=RULE, fill="#FFFFFF", ico_size=38):
        self.els.append(
            f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{fill}" stroke="{accent}" stroke-width="1.35"/>'
        )
        ix = x + 10
        iy = y + (h - ico_size) / 2
        self.icon(ico, ix, iy, ico_size)
        tx = ix + ico_size + 10
        n = len(lines)
        if n == 0:
            self.els.append(
                f'<text x="{tx}" y="{y + h / 2 + 4}" font-family="{FONT}" font-size="11.8" font-weight="700" fill="{INK}">{xml_escape(title)}</text>'
            )
        elif n == 1:
            self.els.append(
                f'<text x="{tx}" y="{y + 25}" font-family="{FONT}" font-size="11.8" font-weight="700" fill="{INK}">{xml_escape(title)}</text>'
            )
            self.els.append(
                f'<text x="{tx}" y="{y + 42}" font-family="{FONT}" font-size="10" fill="{MUTED}">{xml_escape(lines[0])}</text>'
            )
        else:
            self.els.append(
                f'<text x="{tx}" y="{y + 21}" font-family="{FONT}" font-size="11.8" font-weight="700" fill="{INK}">{xml_escape(title)}</text>'
            )
            for i, ln in enumerate(lines[:3]):
                self.els.append(
                    f'<text x="{tx}" y="{y + 36 + i * 14}" font-family="{FONT}" font-size="9.8" fill="{MUTED}">{xml_escape(ln)}</text>'
                )
        label_txt = title + ("\n" + "\n".join(lines) if lines else "")
        self.drawio_nodes.append((cid, x, y, w, h, label_txt, fill, accent))

    def arrow(self, pts, colour=MUTED, marker="arrow", dashed=False, num=None, label="", lx=None, ly=None):
        p = " ".join(f"{a},{b}" for a, b in pts)
        dash = ' stroke-dasharray="5,4"' if dashed else ""
        self.arrows.append(
            f'<polyline points="{p}" fill="none" stroke="{colour}" stroke-width="1.75"{dash} marker-end="url(#{marker})"/>'
        )
        if num is not None or label:
            if lx is None or ly is None:
                mid = len(pts) // 2
                lx = (pts[mid - 1][0] + pts[mid][0]) / 2
                ly = (pts[mid - 1][1] + pts[mid][1]) / 2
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
            elif label:
                pw = len(label) * 5.6 + 12
                self.arrows.append(
                    f'<rect x="{lx - pw / 2:.1f}" y="{ly - 9:.1f}" width="{pw:.1f}" height="16" rx="4" '
                    f'fill="#FFFFFF" fill-opacity="0.96"/>'
                )
                self.arrows.append(
                    f'<text x="{lx:.1f}" y="{ly + 2.5:.1f}" text-anchor="middle" font-family="{FONT}" '
                    f'font-size="9.5" font-weight="600" fill="{colour}">{xml_escape(label)}</text>'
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
            ("arrowBlue", AZURE_BLUE),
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
        cells = [
            '<mxCell id="0"/>',
            '<mxCell id="1" parent="0"/>',
        ]
        for cid, x, y, w, h, label, fill, stroke in self.drawio_nodes:
            style = f"rounded=1;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};fontFamily=DM Sans;fontSize=11;align=left;spacingLeft=10;"
            cells.append(
                f'<mxCell id="{xml_escape(cid)}" value="{xml_escape(label)}" style="{style}" vertex="1" parent="1">'
                f'<mxGeometry x="{x}" y="{y}" width="{w}" height="{h}" as="geometry"/></mxCell>'
            )
        return (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<mxfile host="DingoDocs" modified="2026-12-10T00:00:00Z" agent="build_azure_architecture.py" version="24.0.0">\n'
            f'  <diagram id="{xml_escape(page_name)}" name="{xml_escape(page_name)}">\n'
            f'    <mxGraphModel dx="1600" dy="1040" grid="1" gridSize="10" guides="1" tooltips="1" connect="1" arrows="1" fold="1" page="1" pageScale="1" pageWidth="{self.w}" pageHeight="{self.h}">\n'
            '      <root>\n        ' + "\n        ".join(cells) + '\n      </root>\n'
            '    </mxGraphModel>\n'
            '  </diagram>\n'
            '</mxfile>\n'
        )


def build_aca():
    b = SvgBuilder(W, H)
    b.header(
        "DingoDocs Azure Reference Architecture — Container Apps (Restricted Private VNet)",
        "Bicep deployment (deploy/azure/bicep/main.bicep) · Zero static Azure keys · Private Endpoints + Zone-Redundant PostgreSQL 16 + Native Azure Blob",
        "Customer Azure Subscription"
    )

    # ---------------- Lane 1: Users, Scanners & Identity ----------------
    b.box(28, 86, 250, 770, title="USERS & IDENTITY", sub="External / Corporate Edge", fill=MIST, stroke=RULE)
    b.card("users_staff", 44, 146, 218, 86, "users.svg", "Pentest Staff & QA",
           ["Web UI · Report Review", "Admin & Evidence Custody", "Office / VPN CIDR"], accent=BRAND)
    b.card("users_portal", 44, 254, 218, 82, "users.svg", "Client Contacts",
           ["Isolated /portal route group", "Published findings & retests", "TLS 1.3 HTTPS"], accent=RULE)
    b.card("ci_mcp", 44, 358, 218, 88, "app-registration.svg", "CI Scanners & MCP",
           ["REST /api/v1 & /api/mcp", "Bearer dd_pat_ / dd_svc_", "Draft-only finding ingest"], accent=OCHRE)
    b.card("entra_id", 44, 480, 218, 96, "entra-id.svg", "Microsoft Entra ID",
           ["OIDC (PKCE) & Per-Org SAML", "MFA & Conditional Access", "Managed Identity token issuer"], accent=AZURE_BLUE, fill=AZURE_TINT)
    b.card("acs_smtp", 44, 610, 218, 92, "communication-services.svg", "Azure Comm. Services",
           ["SMTP STARTTLS (port 587)", "or Microsoft 365 Relay", "Invites, verify & resets"], accent=AZURE_BLUE, fill="#FFFFFF")
    b.card("ai_foundry", 44, 724, 218, 96, "openai.svg", "Azure OpenAI (Optional)",
           ["Regional australiaeast", "Private Endpoint inference", "Write-up assistance only"], accent=RULE, fill="#FFFFFF")

    # ---------------- Lane 2: Azure Subscription / VNet ----------------
    b.box(316, 86, 860, 770, title="Azure Resource Group (rg-dingo-prod · Australia East)",
          sub="Virtual Network vnet-dingo-prod (10.20.0.0/16) · Private DNS Zones (privatelink.*) · Managed Identity dingo-prod-mi",
          fill=VNET_FILL, stroke=AZURE_BORDER, title_color=AZURE_DEEP, ico="vnet.svg", badge="NetworkMode: Restricted")

    # Edge / App Gateway WAF Subnet
    b.box(336, 144, 820, 112, title="Edge Subnet (snet-app-gateway · 10.20.4.0/24)",
          sub="TLS 1.3 termination · 110 MiB upload headroom · OWASP CRS 3.2 · X-Request-Id forwarding",
          fill="#FFFFFF", stroke=AZURE_BLUE, title_color=AZURE_DEEP, ico="waf.svg")
    b.card("appgw", 354, 198, 376, 48, "app-gateway.svg", "Azure Application Gateway + WAF v2",
           ["Public HTTPS 443 -> Internal ACA FQDN (private TLS)"], accent=AZURE_BLUE, ico_size=32)
    b.card("frontdoor", 756, 198, 382, 48, "front-door.svg", "Optional: Azure Front Door Premium",
           ["Global edge WAF + Private Link to App Gateway"], accent=RULE, ico_size=32)

    # Delegated ACA Subnet (generous 28px gutter above & below for flow pills)
    b.box(336, 286, 820, 240, title="Container Apps Subnet (snet-aca-infrastructure · 10.20.0.0/23 · NSG)",
          sub="Azure Container Apps Environment (cae-dingo-prod) · Zone-Redundant · Internal-only ingress",
          fill="#FFFFFF", stroke=BRAND, title_color=BRAND_DEEP, ico="container-apps-env.svg")
    b.card("aca_app", 354, 340, 420, 94, "container-apps.svg", "DingoDocs App + Go Job Dispatcher",
           ["ca-dingo-prod · 2–6 replicas · non-root UID 1001",
            "Next.js 16 RSC + Go internal/jobs (delivery & node lanes)",
            "Probes: /api/health & /api/ready · SSRF-guarded egress"], accent=BRAND, fill=TINT, ico_size=40)
    b.card("aca_migrate", 796, 340, 342, 94, "container-apps.svg", "Migration Job (One-Shot)",
           ["caj-dingo-prod-migrate (Manual trigger)",
            "Exec: node dist/migrate.cjs",
            "Idempotent Drizzle migrations before rollout"], accent=OCHRE, fill="#FFFFFF", ico_size=36)
    b.card("uami", 354, 448, 420, 66, "managed-identity.svg", "User-Assigned Managed Identity (dingo-prod-mi)",
           ["Storage Blob Data Contributor + Blob Delegator (User Delegation SAS)",
            "Key Vault Secrets User + ACR AcrPull · Zero static Azure keys"], accent=TEAL, fill=TEAL_TINT, ico_size=36)
    b.card("nat_gw", 796, 448, 342, 66, "nat-gateway.svg", "Azure NAT Gateway (Optional)",
           ["Static outbound IP for allowlisted webhooks",
            "SSRF connect-time IP checks on every request"], accent=RULE, fill="#FFFFFF", ico_size=34)

    # Delegated PostgreSQL Subnet + Private Endpoints Subnet (y=558 -> 32px clean gutter)
    b.box(336, 558, 412, 278, title="PostgreSQL Subnet (10.20.2.0/24)",
          sub="Delegated · Public Access Disabled",
          fill="#FFFFFF", stroke=AZURE_BLUE, title_color=AZURE_DEEP, ico="nsg.svg")
    b.card("pg_flex", 354, 612, 376, 104, "postgresql.svg", "Azure Database for PostgreSQL 16",
           ["Flexible Server · Zone-Redundant HA (prod)",
            "require_secure_transport=on · TLS 1.2+",
            "RLS role dingodocs_tenant enforced per tenant"], accent=AZURE_BLUE, fill=AZURE_TINT, ico_size=40)
    b.card("pg_dns", 354, 732, 376, 86, "private-dns.svg", "Private DNS & Geo-Redundant Backup",
           ["privatelink.postgres.database.azure.com",
            "35-day PITR + geo-redundant backup",
            "pgAudit & pg_stat_statements enabled"], accent=RULE, ico_size=34)

    b.box(768, 558, 388, 278, title="Private Endpoints Subnet (10.20.3.0/24)",
          sub="NSG: Allow 443 from ACA Subnet only",
          fill="#FFFFFF", stroke=TEAL, title_color=TEAL, ico="private-endpoint.svg")
    b.card("pe_blob", 786, 612, 352, 60, "private-endpoint.svg", "PE: Azure Blob Storage",
           ["privatelink.blob.core.windows.net"], accent=TEAL, fill=TEAL_TINT, ico_size=32)
    b.card("pe_kv", 786, 686, 352, 60, "private-endpoint.svg", "PE: Azure Key Vault",
           ["privatelink.vaultcore.azure.net"], accent=TEAL, fill=TEAL_TINT, ico_size=32)
    b.card("pe_acr", 786, 760, 352, 60, "private-endpoint.svg", "PE: Azure Container Registry",
           ["privatelink.azurecr.io"], accent=TEAL, fill=TEAL_TINT, ico_size=32)

    # ---------------- Lane 3: Azure Platform PaaS & Governance ----------------
    b.box(1214, 86, 358, 770, title="AZURE PLATFORM SERVICES", sub="Private Link Only · Public Access Disabled",
          fill=AZURE_TINT, stroke=AZURE_BORDER, title_color=AZURE_DEEP, ico="resource-group.svg")
    b.card("blob_storage", 1232, 146, 322, 108, "storage-account.svg", "Azure Storage Account (Blob)",
           ["STORAGE_PROVIDER=azure · Standard_ZRS",
            "allowSharedKeyAccess=false · Public=false",
            "Blob Versioning + 30d soft delete + UDS SAS"], accent=AZURE_BLUE, fill="#FFFFFF", ico_size=40)
    b.card("key_vault", 1232, 276, 322, 104, "key-vault.svg", "Azure Key Vault (Standard)",
           ["RBAC enabled · Purge Protection + 90d SD",
            "DATABASE_URL · BETTER_AUTH_SECRET",
            "INTEGRATION_ENCRYPTION_KEY · SMTP/Entra"], accent=AZURE_BLUE, fill="#FFFFFF", ico_size=40)
    b.card("acr_reg", 1232, 402, 322, 92, "acr.svg", "Azure Container Registry (Premium)",
           ["adminUserEnabled=false · AcrPull via MI",
            "Private Link · 30d untagged retention",
            "Pinned DingoDocs OCI image digests"], accent=AZURE_BLUE, fill="#FFFFFF", ico_size=40)
    b.card("log_analytics", 1232, 516, 322, 98, "log-analytics.svg", "Log Analytics & App Insights",
           ["90–730d retention · Diagnostic settings",
            "ACA console/system + PostgreSQL + KV + Blob",
            "OpenTelemetry OTLP traces (dingodocs)"], accent=AZURE_BLUE, fill="#FFFFFF", ico_size=40)
    b.card("sentinel", 1232, 636, 322, 94, "sentinel.svg", "Microsoft Sentinel (Optional)",
           ["Reuse agency workspace via resource ID",
            "SIEM audit correlation & KQL detections",
            "No raw evidence or secrets in logs"], accent=BRAND, fill="#FFFFFF", ico_size=40)
    b.card("backup_vault", 1232, 752, 322, 84, "recovery-vault.svg", "Coordinated Backup & DR",
           ["pg_dump + Blob version manifest (SHA-256)",
            "Azure PostgreSQL PITR + Blob Versioning"], accent=GREEN, fill="#FFFFFF", ico_size=38)

    # ---------------- Arrows & Numbered Flows ----------------
    # 1. Users -> App Gateway
    b.arrow([(262, 189), (298, 189), (298, 222), (354, 222)], colour=BRAND, marker="arrowBrand",
            num="1", label="HTTPS 443", lx=296, ly=172)
    b.arrow([(262, 295), (298, 295), (298, 222)], colour=BRAND, marker="arrowBrand")
    b.arrow([(262, 402), (298, 402), (298, 222)], colour=OCHRE, marker="arrowOchre")

    # 2. App Gateway -> ACA App (pill sits cleanly in the 256..286 gutter)
    b.arrow([(542, 246), (542, 340)], colour=BRAND, marker="arrowBrand",
            num="2", label="TLS -> :3000", lx=542, ly=271)

    # 3. Entra ID OIDC/SAML & MI Token
    b.arrow([(262, 528), (308, 528), (308, 388), (354, 388)], colour=AZURE_BLUE, marker="arrowBlue",
            num="3", label="OIDC / SAML", lx=296, ly=510, dashed=True)

    # 4. ACA -> PostgreSQL Flexible Server (pill cleanly in 526..558 gutter)
    b.arrow([(470, 434), (470, 448)], colour=TEAL, marker="arrowTeal", dashed=True)
    b.arrow([(540, 514), (540, 612)], colour=AZURE_BLUE, marker="arrowBlue",
            num="4", label="TLS 5432 + RLS", lx=540, ly=542)

    # 5. ACA -> Private Endpoints -> PaaS (pill cleanly in 526..558 gutter)
    b.arrow([(774, 482), (786, 482), (786, 542), (960, 542), (960, 612)], colour=TEAL, marker="arrowTeal",
            num="5", label="MI Private Link", lx=878, ly=542)
    b.arrow([(1138, 642), (1184, 642), (1184, 200), (1232, 200)], colour=TEAL, marker="arrowTeal")
    b.arrow([(1138, 716), (1194, 716), (1194, 328), (1232, 328)], colour=TEAL, marker="arrowTeal")
    b.arrow([(1138, 790), (1204, 790), (1204, 448), (1232, 448)], colour=TEAL, marker="arrowTeal")

    # 6. Telemetry -> Log Analytics / Sentinel
    b.arrow([(1156, 390), (1174, 390), (1174, 565), (1232, 565)], colour=AZURE_BLUE, marker="arrowBlue",
            dashed=True, num="6", label="Logs/OTLP", lx=1192, ly=498)
    b.arrow([(1393, 614), (1393, 636)], colour=BRAND, marker="arrowBrand")

    # Legend
    b.legend(876, 144, "Request, Identity & Governance Flows (Numbers match connectors above)", [
        ("1", BRAND, "Staff, Client Portal (/portal), and CI/MCP clients connect via TLS 1.3 to App Gateway WAF v2 (110 MiB limit)."),
        ("2", BRAND, "App Gateway routes to internal Container Apps (2–6 replicas); probes verify /api/health and /api/ready."),
        ("3", AZURE_BLUE, "Better Auth 1.7 uses Entra ID OIDC (PKCE) or per-org SAML 2.0; Managed Identity issues zero-key tokens."),
        ("4", AZURE_BLUE, "App & Migration Job connect via VNet TLS 1.2+ to PostgreSQL 16; tenant work runs as dingodocs_tenant RLS."),
        ("5", TEAL, "Managed Identity accesses Blob Storage (User Delegation SAS), Key Vault, and ACR over Private Endpoints."),
        ("6", AZURE_BLUE, "Structured JSON logs, PaaS diagnostics (PG/KV/Blob/ACR), and OTLP traces stream to Log Analytics & Sentinel."),
    ])
    return b


def build_aks():
    b = SvgBuilder(W, H)
    b.header(
        "DingoDocs Azure Enterprise Architecture — Azure Kubernetes Service (AKS)",
        "Helm chart (charts/dingodocs/values-azure-aks.yaml) · Microsoft Entra Workload Identity · External Secrets (Key Vault) · Multi-AZ HA",
        "Azure Kubernetes Service"
    )

    # ---------------- Lane 1: Users & CI/CD ----------------
    b.box(28, 86, 246, 770, title="INGRESS & DELIVERY", sub="Identity, Users & GitOps", fill=MIST, stroke=RULE)
    b.card("aks_users", 44, 146, 214, 88, "users.svg", "Pentest Teams & Clients",
           ["HTTPS 443 · Web & /portal", "REST /api/v1 & /api/mcp", "OIDC / SAML 2.0 SSO"], accent=BRAND)
    b.card("aks_entra", 44, 256, 214, 96, "entra-id.svg", "Microsoft Entra ID",
           ["OIDC Issuer (Workload ID)", "Federated Identity Creds", "App SSO & Conditional Access"], accent=AZURE_BLUE, fill=AZURE_TINT)
    b.card("aks_appgw", 44, 376, 214, 96, "app-gateway.svg", "App Gateway / WAF",
           ["Managed App Routing or", "App Gateway for Containers", "TLS 1.3 · 110 MiB body limit"], accent=AZURE_BLUE)
    b.card("aks_acs", 44, 496, 214, 84, "communication-services.svg", "ACS / M365 SMTP",
           ["STARTTLS port 587", "Verification & invite mail"], accent=RULE)
    b.card("aks_bastion", 44, 604, 214, 88, "bastion.svg", "Azure Bastion / Jump",
           ["Private AKS API access", "DBA RLS role bootstrap", "Helm & kubectl operations"], accent=OCHRE)
    b.card("aks_backup", 44, 716, 214, 100, "recovery-vault.svg", "Azure Backup / PITR",
           ["PostgreSQL 35d geo-backup", "Blob Versioning + soft delete", "Coordinated DR runbook"], accent=GREEN)

    # ---------------- Lane 2: AKS Cluster inside VNet ----------------
    b.box(310, 86, 876, 770, title="Private VNet (10.20.0.0/16) — Azure Kubernetes Service (AKS · Multi-AZ)",
          sub="Namespace: dingodocs · PodSecurityStandard: restricted · NetworkPolicy enabled · Helm release: dingodocs",
          fill=VNET_FILL, stroke=AZURE_BORDER, title_color=AZURE_DEEP, ico="aks.svg", badge="Entra Workload Identity")

    # Ingress / NetworkPolicy strip
    b.box(330, 144, 836, 108, title="Cluster Ingress & Network Enforcement (app-routing-system / Azure CNI Powered by Cilium)",
          sub="Ingress TLS termination (secret dingodocs-tls) · Default-deny NetworkPolicy allowing ingress :3000 & scoped egress (5432, 443, 587)",
          fill="#FFFFFF", stroke=AZURE_BLUE, title_color=AZURE_DEEP, ico="nsg.svg")
    b.card("aks_ing", 348, 198, 390, 44, "waf.svg", "Ingress Controller (webapprouting / AGC)",
           ["proxy-body-size: 110m · timeout: 180s"], accent=AZURE_BLUE, ico_size=30)
    b.card("aks_eso", 760, 198, 388, 44, "key-vault.svg", "External Secrets Operator (ClusterSecretStore)",
           ["Syncs Key Vault -> dingodocs-azure-kv-runtime (1h)"], accent=TEAL, fill=TEAL_TINT, ico_size=30)

    # Workload Pods across AZs (generous 32px gutters at 252..284 and 562..594)
    b.box(330, 284, 836, 278, title="Namespace: dingodocs (Deployment dingodocs-web · HPA 2–6 Pods · PDB minAvailable: 1)",
          sub="TopologySpreadConstraints across AZ 1 / AZ 2 / AZ 3 · readOnlyRootFilesystem: true · runAsUser: 1001 · drop ALL",
          fill="#FFFFFF", stroke=BRAND, title_color=BRAND_DEEP, ico="aks.svg")

    b.card("pod_az1", 348, 338, 258, 134, "container-apps.svg", "Pod Replica (AZ 1)",
           ["init: node dist/migrate.cjs",
            "web: Next.js 16 + Go jobs",
            "tmpfs /tmp & .next/cache"], accent=BRAND, fill=TINT, ico_size=36)
    b.card("pod_az2", 622, 338, 258, 134, "container-apps.svg", "Pod Replica (AZ 2)",
           ["init: node dist/migrate.cjs",
            "web: Next.js 16 + Go jobs",
            "Probes: /api/health & /ready"], accent=BRAND, fill=TINT, ico_size=36)
    b.card("pod_az3", 896, 338, 252, 134, "container-apps.svg", "HPA Scale-Out (AZ 3)",
           ["Auto-scales 2 -> 6 replicas",
            "75% CPU / 80% Mem trigger",
            "PostgreSQL SKIP LOCKED jobs"], accent=OCHRE, fill="#FFFFFF", ico_size=36)

    b.card("sa_wi", 348, 486, 800, 62, "managed-identity.svg", "ServiceAccount (dingodocs) + Projected Entra OIDC Token (azure.workload.identity/use: true)",
           ["Exchanges short-lived Kubernetes OIDC token with Entra ID for User-Assigned Managed Identity access token — zero client secrets or storage keys"],
           accent=TEAL, fill=TEAL_TINT, ico_size=36)

    # Data & Private Link Subnets (y=594 -> 32px clean gutter)
    b.box(330, 594, 408, 242, title="PostgreSQL Delegated Subnet (10.20.2.0/24)",
          sub="Private DNS: privatelink.postgres.database.azure.com",
          fill="#FFFFFF", stroke=AZURE_BLUE, title_color=AZURE_DEEP, ico="postgresql.svg")
    b.card("aks_pg", 348, 648, 372, 104, "postgresql.svg", "Azure PostgreSQL 16 Flexible Server",
           ["Zone-Redundant HA · TLS 1.2+ enforced",
            "App user member of dingodocs_tenant (RLS)",
            "pg_stat_statements + pgAudit enabled"], accent=AZURE_BLUE, fill=AZURE_TINT, ico_size=38)
    b.card("aks_pg_dns", 348, 766, 372, 54, "private-dns.svg", "Private DNS Resolution",
           ["Zero public IP · VNet-linked private zone"], accent=RULE, ico_size=30)

    b.box(758, 594, 408, 242, title="Private Endpoints Subnet (10.20.3.0/24)",
          sub="NSG-restricted Private Link for PaaS data plane",
          fill="#FFFFFF", stroke=TEAL, title_color=TEAL, ico="private-endpoint.svg")
    b.card("aks_pe1", 776, 648, 372, 50, "private-endpoint.svg", "Private Endpoint -> Azure Blob Storage",
           ["User Delegation SAS via Workload Identity"], accent=TEAL, fill=TEAL_TINT, ico_size=30)
    b.card("aks_pe2", 776, 710, 372, 50, "private-endpoint.svg", "Private Endpoint -> Azure Key Vault",
           ["External Secrets / CSI SecretProviderClass"], accent=TEAL, fill=TEAL_TINT, ico_size=30)
    b.card("aks_pe3", 776, 772, 372, 50, "private-endpoint.svg", "Private Endpoint -> Azure Container Registry",
           ["AKS kubelet AcrPull via Managed Identity"], accent=TEAL, fill=TEAL_TINT, ico_size=30)

    # ---------------- Lane 3: Azure Backing Services ----------------
    b.box(1220, 86, 352, 770, title="AZURE DATA & OBSERVABILITY", sub="Private Link · RBAC Only",
          fill=AZURE_TINT, stroke=AZURE_BORDER, title_color=AZURE_DEEP, ico="subscription.svg")
    b.card("aks_blob", 1238, 146, 316, 114, "storage-account.svg", "Azure Blob Storage (ZRS)",
           ["STORAGE_PROVIDER=azure",
            "allowSharedKeyAccess=false",
            "Blob Versioning + 30d Soft Delete"], accent=AZURE_BLUE, fill="#FFFFFF", ico_size=40)
    b.card("aks_kv", 1238, 282, 316, 114, "key-vault.svg", "Azure Key Vault (RBAC)",
           ["Purge Protection + 90d Soft Delete",
            "Holds DB URL, Auth & AES keys",
            "Zero secrets committed in Git/Helm"], accent=AZURE_BLUE, fill="#FFFFFF", ico_size=40)
    b.card("aks_acr", 1238, 418, 316, 102, "acr.svg", "Azure Container Registry",
           ["Premium SKU · Private Endpoint",
            "Signed/pinned OCI image tags",
            "Defender for Containers scanning"], accent=AZURE_BLUE, fill="#FFFFFF", ico_size=40)
    b.card("aks_mon", 1238, 542, 316, 110, "monitor.svg", "Azure Monitor & Container Insights",
           ["Prometheus metrics + pod JSON logs",
            "OpenTelemetry OTLP exporter",
            "Alerts on deadLetter > 0 & 5xx"], accent=AZURE_BLUE, fill="#FFFFFF", ico_size=40)
    b.card("aks_sent", 1238, 674, 316, 110, "sentinel.svg", "Log Analytics & Sentinel",
           ["Central security audit workspace",
            "AKS audit + PG + KV + Blob logs",
            "SIEM webhook + KQL hunting"], accent=BRAND, fill="#FFFFFF", ico_size=40)

    # ---------------- Arrows ----------------
    b.arrow([(258, 190), (282, 190), (282, 424), (258, 424)], colour=BRAND, marker="arrowBrand")
    b.arrow([(258, 424), (294, 424), (294, 220), (348, 220)], colour=BRAND, marker="arrowBrand",
            num="1", label="TLS 1.3", lx=290, ly=365)
    b.arrow([(540, 242), (540, 338)], colour=BRAND, marker="arrowBrand",
            num="2", label="Service :80->3000", lx=540, ly=268)
    b.arrow([(258, 304), (304, 304), (304, 517), (348, 517)], colour=AZURE_BLUE, marker="arrowBlue",
            dashed=True, num="3", label="OIDC Token", lx=292, ly=478)
    b.arrow([(534, 548), (534, 648)], colour=AZURE_BLUE, marker="arrowBlue",
            num="4", label="TLS 5432 + RLS", lx=534, ly=578)
    b.arrow([(954, 548), (954, 648)], colour=TEAL, marker="arrowTeal",
            num="5", label="Workload ID PE", lx=954, ly=578)
    b.arrow([(1148, 673), (1192, 673), (1192, 203), (1238, 203)], colour=TEAL, marker="arrowTeal")
    b.arrow([(1148, 735), (1202, 735), (1202, 339), (1238, 339)], colour=TEAL, marker="arrowTeal")
    b.arrow([(1148, 797), (1210, 797), (1210, 469), (1238, 469)], colour=TEAL, marker="arrowTeal")
    b.arrow([(1166, 405), (1184, 405), (1184, 597), (1238, 597)], colour=AZURE_BLUE, marker="arrowBlue",
            dashed=True, num="6", label="OTLP/Logs", lx=1198, ly=530)
    b.arrow([(1396, 652), (1396, 674)], colour=BRAND, marker="arrowBrand")

    b.legend(876, 144, "Enterprise AKS Runtime, Workload Identity & Security Flows", [
        ("1", BRAND, "Users and CI/MCP clients terminate TLS 1.3 at App Gateway WAF / App Routing Ingress (110 MiB limit)."),
        ("2", BRAND, "Ingress routes to DingoDocs ClusterIP Service (:80 -> :3000); initContainer runs Drizzle migrations."),
        ("3", AZURE_BLUE, "Entra Workload Identity exchanges projected K8s OIDC tokens for Managed Identity — zero static keys."),
        ("4", AZURE_BLUE, "Pods connect via delegated private subnet TLS 1.2+ to PostgreSQL 16 with dingodocs_tenant RLS active."),
        ("5", TEAL, "External Secrets syncs Key Vault; Pods stream evidence to Blob Storage & User Delegation SAS via PEs."),
        ("6", AZURE_BLUE, "Container Insights, OTLP traces, and PaaS audit logs feed Azure Monitor, Log Analytics & Sentinel."),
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
        sys.exit("rsvg-convert is required to render high-DPI PNGs (brew install librsvg)")
    subprocess.run([rsvg, "-z", "2", "-o", png_path, svg_path], check=True)
    print(f"Wrote {svg_path}")
    print(f"Wrote {png_path}")
    print(f"Wrote {drawio_path}")


def main():
    write_diagram(build_aca(), "dingodocs-azure-aca-architecture")
    write_diagram(build_aks(), "dingodocs-azure-aks-architecture")


if __name__ == "__main__":
    main()
