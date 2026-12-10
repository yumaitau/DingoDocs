#!/usr/bin/env python3
"""Generates docs/rewrite/parity/OWNERSHIP.md and docs/rewrite/parity/<domain>.md.

Every file under src/ (and the e2e/testerarmy suites, scripts, deploy
assets that need porting) is assigned to exactly ONE domain by the ordered
RULES below (first match wins). The script fails if any src/ file is
unassigned. Run from the repo root:

    python3 -I tools/rewrite/ownership.py

Foundation owns this script. Domain agents must not edit OWNERSHIP.md by
hand; they extend their own <domain>.md below the generated inventory.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
from collections import defaultdict

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

DOMAINS = [
    "foundation",
    "auth-core",
    "auth-federation",
    "engagements",
    "findings",
    "reports",
    "portal",
    "imports-exchange",
    "platform",
    "integrations-ops",
    "tooling",
]

GO_PACKAGE = {
    "foundation": "internal/{config,db,httpx,apperr,authz,auth/session,audit,events,storage,email,server,webui,app}",
    "auth-core": "internal/app/authcore",
    "auth-federation": "internal/app/authfederation",
    "engagements": "internal/app/engagements",
    "findings": "internal/app/findings",
    "reports": "internal/app/reports",
    "portal": "internal/app/portal",
    "imports-exchange": "internal/app/importsexchange",
    "platform": "internal/app/platform",
    "integrations-ops": "internal/app/integrationsops (+ internal/jobs, internal/outbound, internal/integrationcrypto)",
    "tooling": "internal/app/tooling",
}

WEB_DIR = {
    "foundation": "web/src/{app,lib,components/ui,routes/index.ts,routes/types.ts,styles}",
    "auth-core": "web/src/routes/authcore.tsx, web/src/domains/authcore/",
    "auth-federation": "web/src/routes/authfederation.tsx, web/src/domains/authfederation/",
    "engagements": "web/src/routes/engagements.tsx, web/src/domains/engagements/",
    "findings": "web/src/routes/findings.tsx, web/src/domains/findings/",
    "reports": "web/src/routes/reports.tsx, web/src/domains/reports/",
    "portal": "web/src/routes/portal.tsx, web/src/domains/portal/",
    "imports-exchange": "web/src/routes/importsexchange.tsx, web/src/domains/importsexchange/",
    "platform": "web/src/routes/platform.tsx, web/src/domains/platform/",
    "integrations-ops": "web/src/routes/integrationsops.tsx, web/src/domains/integrationsops/",
    "tooling": "web/src/routes/tooling.tsx, web/src/domains/tooling/",
}

# (regex on repo-relative path, domain). First match wins. Order matters:
# specific files before directories.
RULES: list[tuple[str, str]] = [
    # ---- foundation: shared infrastructure ported into internal/* or web/src/{lib,components/ui}
    (r"^src/db/(index|tenant)\.ts$", "foundation"),
    (r"^src/db/tenant\.(integration\.)?test\.ts$", "foundation"),
    (r"^src/db/migrations/", "foundation"),
    (r"^src/db/schema/", "foundation"),
    (r"^src/lib/permissions/", "foundation"),
    (r"^src/lib/api/(responses|scopes)\.ts$", "foundation"),
    (r"^src/lib/api/authentication(\.test)?\.ts$", "foundation"),
    (r"^src/lib/audit/", "foundation"),
    (r"^src/lib/errors(\.test)?\.ts$", "foundation"),
    (r"^src/lib/utils\.ts$", "foundation"),
    (r"^src/lib/observability/logger(\.test)?\.ts$", "foundation"),
    (r"^src/lib/security/(request-body|internal-path)(\.test)?\.ts$", "foundation"),
    (r"^src/lib/auth/(session|secret|errors|active-organisation|membership-sessions|mfa-policy|mfa-modes|pathname-signature)(\.test)?\.ts$", "foundation"),
    (r"^src/lib/auth/mfa-policy\.test\.ts$", "foundation"),
    (r"^src/components/ui/", "foundation"),
    (r"^src/components/(radix-pointer-events-reset|route-error)\.tsx$", "foundation"),
    (r"^src/app/(globals\.css|layout\.tsx|not-found\.tsx|global-error\.tsx)$", "foundation"),
    (r"^src/app/\(app\)/(layout|error)\.tsx$", "foundation"),
    (r"^src/app/\(portal\)/portal/(layout|error)\.tsx$", "foundation"),
    (r"^src/app/api/(health|ready)/", "foundation"),
    (r"^src/proxy\.ts$", "foundation"),
    (r"^src/server/repositories/tenant(\.integration\.test)?\.ts$", "foundation"),
    (r"^src/server/testing/", "foundation"),
    (r"^src/test/server-only\.ts$", "foundation"),

    # ---- auth-federation
    (r"^src/lib/auth/(saml-|providers)", "auth-federation"),
    (r"^src/server/services/(saml-sso|scim|domain-verification)", "auth-federation"),
    (r"^src/app/api/auth/saml/", "auth-federation"),
    (r"^src/app/api/scim/", "auth-federation"),
    (r"^src/test/saml-idp\.ts$", "auth-federation"),

    # ---- auth-core
    (r"^src/lib/auth/", "auth-core"),
    (r"^src/app/api/auth/", "auth-core"),
    (r"^src/app/\(auth\)/", "auth-core"),
    (r"^src/app/\(app\)/account/security/", "auth-core"),
    (r"^src/app/\(portal\)/portal/security/", "portal"),
    (r"^src/app/onboarding/", "auth-core"),
    (r"^src/app/invite/", "auth-core"),
    (r"^src/server/services/account-security\.ts$", "auth-core"),
    (r"^src/server/actions/organisations\.ts$", "auth-core"),
    (r"^src/lib/email/", "integrations-ops"),
    (r"^src/test/e2e-rate-limit(\.test)?\.ts$", "auth-core"),

    # ---- engagements
    (r"^src/lib/clients/", "engagements"),
    (r"^src/app/\(app\)/(clients|engagements|schedule|programs|opportunities|tasks|runbooks)/", "engagements"),
    (r"^src/app/api/v1/engagements/\[id\]/(evidence)/", "findings"),
    (r"^src/app/api/v1/engagements/\[id\]/(imports)/", "imports-exchange"),
    (r"^src/app/api/v1/(clients|engagements|tasks)/", "engagements"),
    (r"^src/features/engagements/", "engagements"),
    (r"^src/components/task-board\.tsx$", "engagements"),
    (r"^src/server/actions/(clients|engagements|engagement-workspace|planning|runbooks)(\.integration\.test)?\.ts$", "engagements"),
    (r"^src/server/services/(engagement-workspace|engagement-guards|engagement-health|engagement-panels|runbooks|client-defaults)(\.integration)?(\.test)?\.ts$", "engagements"),
    (r"^src/db/seeds/runbook-library\.ts$", "engagements"),

    # ---- findings (+ evidence)
    (r"^src/lib/findings/", "findings"),
    (r"^src/lib/intel/", "findings"),
    (r"^src/lib/api/finding-input\.ts$", "findings"),
    (r"^src/lib/api/key-lifetime(\.test)?\.ts$", "integrations-ops"),
    (r"^src/lib/security/upload(\.test)?\.ts$", "findings"),
    (r"^src/app/\(app\)/findings-library/", "findings"),
    (r"^src/app/api/v1/(findings|templates|evidence)/", "findings"),
    (r"^src/features/(findings|evidence)/", "findings"),
    (r"^src/components/markdown-field(\.test)?\.tsx$", "findings"),
    (r"^src/server/actions/(findings|evidence|finding-assist)\.ts$", "findings"),
    (r"^src/server/services/(findings|evidence|finding-schedule|retest-api)(\.integration)?(\.test)?\.ts$", "findings"),
    (r"^src/server/services/review-guards\.integration\.test\.ts$", "findings"),
    (r"^src/db/seeds/finding-library\.ts$", "findings"),

    # ---- reports
    (r"^src/lib/reports/portal-sheet(\.test)?\.ts$", "portal"),
    (r"^src/lib/reports/", "reports"),
    (r"^src/app/\(app\)/(reports|templates)/", "reports"),
    (r"^src/app/api/v1/reports/", "reports"),
    (r"^src/components/reports/", "reports"),
    (r"^src/server/actions/reports\.ts$", "reports"),
    (r"^src/server/services/(reports|report-renderers|report-diff|report-client-view)(\.integration)?(\.test)?\.ts$", "reports"),
    (r"^src/server/services/fixtures/starter-report", "reports"),

    # ---- portal
    (r"^src/app/\(portal\)/", "portal"),
    (r"^src/app/api/portal/", "portal"),
    (r"^src/components/client-portal-shell\.tsx$", "platform"),
    (r"^src/server/actions/client-portal\.ts$", "portal"),
    (r"^src/server/services/(client-portal|comments)(\.integration)?(\.test)?\.ts$", "portal"),

    # ---- imports-exchange
    (r"^src/lib/imports/", "imports-exchange"),
    (r"^src/app/\(app\)/imports/", "imports-exchange"),
    (r"^src/app/api/v1/imports/", "imports-exchange"),
    (r"^src/app/api/exports/organisation/", "imports-exchange"),
    (r"^src/server/actions/data-exchange\.ts$", "imports-exchange"),
    (r"^src/server/services/data-exchange(-safety)?(\.integration)?(\.test)?\.ts$", "imports-exchange"),

    # ---- integrations-ops
    (r"^src/lib/(integrations|jobs|storage|marketplace|observability)/", "integrations-ops"),
    (r"^src/lib/security/outbound-url(\.test)?\.ts$", "integrations-ops"),
    (r"^src/app/\(app\)/integrations/", "integrations-ops"),
    (r"^src/app/api/v1/(webhooks|notification-channels)/", "integrations-ops"),
    (r"^src/app/api/internal/", "integrations-ops"),
    (r"^src/server/actions/integrations\.ts$", "integrations-ops"),
    (r"^src/server/services/(webhooks|notifications|domain-events|jira|ado|github-issues|servicenow|ai|ai-base-url|delivery-retention|integrations)(\.integration)?(\.test)?\.ts$", "integrations-ops"),
    (r"^src/instrumentation\.ts$", "integrations-ops"),

    # ---- platform
    (r"^src/lib/(i18n|time-zone)(\.test)?\.ts$", "platform"),
    (r"^src/app/(page\.tsx|page\.module\.css)$", "platform"),
    (r"^src/app/\(app\)/(dashboard|analytics|audit|settings|team)/", "platform"),
    (r"^src/app/account/preferences/", "platform"),
    (r"^src/app/api/(search|notifications|openapi)/", "platform"),
    (r"^src/app/api/exports/audit/", "platform"),
    (r"^src/components/(app-shell|analytics-charts|locale-switch|page-header)\.tsx$", "platform"),
    (r"^src/server/actions/(preferences|security)\.ts$", "platform"),
    (r"^src/server/services/(dashboard|analytics|global-search|retention|security-retention)(\.integration)?(\.test)?\.ts$", "platform"),

    # ---- tooling
    (r"^src/mcp/", "tooling"),
    (r"^src/app/api/mcp/", "tooling"),
    (r"^src/db/seeds/index\.ts$", "tooling"),
    (r"^src/test/e2e-origin(\.test)?\.ts$", "tooling"),
]

# Non-src assets that also need an owner (porting targets).
EXTRA_RULES: list[tuple[str, str]] = [
    (r"^scripts/run-migrations\.ts$", "foundation"),
    (r"^scripts/(dingodocs\.mjs|run-testerarmy-tests\.mjs|run-lightpanda-tests\.mjs|capture-readme-screenshots?\.ts|render-report-fixture\.ts|ci-change-scope\.sh)$", "tooling"),
    (r"^scripts/(enforce-marketplace-license\.ts|embed-marketplace-identity\.mjs|esbuild-import-meta-url\.js)$", "integrations-ops"),
    (r"^(Dockerfile|Dockerfile\.dev|docker-compose\.yml|docker-entrypoint\.sh)$", "tooling"),
    (r"^(playwright\.config\.ts|playwright\.lightpanda\.config\.ts|e2e\.config\.ts)$", "tooling"),
    (r"^tests/e2e/support/", "tooling"),
    (r"^tests/e2e/lightpanda/", "tooling"),
    (r"^tests/testerarmy/support/", "tooling"),
    (r"^tests/testerarmy/(README|VERIFICATION)\.md$", "tooling"),
]

# Acceptance suites: a spec belongs to the domain whose behaviour it mostly
# exercises; every domain must keep ALL suites green.
TEST_SUITES = {
    "tests/e2e/auth.spec.ts": "auth-core",
    "tests/e2e/mfa.spec.ts": "auth-core",
    "tests/e2e/account-security.spec.ts": "auth-core",
    "tests/e2e/landing.spec.ts": "platform",
    "tests/e2e/platform.spec.ts": "platform",
    "tests/e2e/report-builder.spec.ts": "reports",
    "tests/testerarmy/auth.setup.e2e.ts": "auth-core",
    "tests/testerarmy/accounts.e2e.ts": "auth-core",
    "tests/testerarmy/filters-auth.e2e.ts": "platform",
    "tests/testerarmy/findings.e2e.ts": "findings",
    "tests/testerarmy/imports.e2e.ts": "imports-exchange",
    "tests/testerarmy/integrations-evidence.e2e.ts": "integrations-ops",
    "tests/testerarmy/planning-methodology.e2e.ts": "engagements",
    "tests/testerarmy/portal.e2e.ts": "portal",
    "tests/testerarmy/reports.e2e.ts": "reports",
    "tests/testerarmy/routes.e2e.ts": "platform",
    "tests/testerarmy/screens.e2e.ts": "platform",
    "tests/testerarmy/shell.e2e.ts": "platform",
    "tests/testerarmy/workflows.e2e.ts": "engagements",
}

# Better Auth endpoints (enumerated from auth.api of the real config).
AUTH_FEDERATION_AUTH_PATHS = re.compile(
    r"^/api/auth/(sso/|callback/|oauth2/|sign-in/social|sign-in/oauth2|oauth-proxy|link-social|unlink-account|list-accounts|account-info|get-access-token|refresh-token)"
)


def classify(path: str, rules) -> str | None:
    for pattern, domain in rules:
        if re.search(pattern, path):
            return domain
    return None


def git_files(*prefixes: str) -> list[str]:
    out = subprocess.run(["git", "ls-files", *prefixes], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return sorted(line for line in out.splitlines() if line)


def next_route(path: str) -> str:
    """src/app/(group)/a/[id]/page.tsx -> /a/:id ; route.ts -> /api/..."""
    p = path[len("src/app"):]
    p = re.sub(r"/\([^)]+\)", "", p)
    p = re.sub(r"/(page\.tsx|route\.ts|route\.go)$", "", p)
    p = re.sub(r"\[\.\.\.([^\]]+)\]", r"*", p)
    p = re.sub(r"\[([^\]]+)\]", r":\1", p)
    return p or "/"


def http_methods(path: str) -> list[str]:
    try:
        text = open(os.path.join(ROOT, path), encoding="utf-8").read()
    except OSError:
        return []
    methods = set(re.findall(r"export (?:async )?function (GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", text))
    methods |= set(re.findall(r"export const (GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b", text))
    methods |= set(re.findall(r"^func (GET|POST|PUT|PATCH|DELETE)\(", text, re.M))
    order = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
    return [m for m in order if m in methods]


def exports(path: str) -> list[str]:
    try:
        text = open(os.path.join(ROOT, path), encoding="utf-8").read()
    except OSError:
        return []
    names = re.findall(r"^export (?:async )?(?:function|const|class|type|interface|enum) (\w+)", text, re.M)
    for block in re.findall(r"^export \{([^}]*)\}", text, re.M):
        names += [n.strip().split(" as ")[-1] for n in block.split(",") if n.strip()]
    seen, out = set(), []
    for n in names:
        if n not in seen:
            seen.add(n)
            out.append(n)
    return out


def test_cases(path: str) -> list[str]:
    try:
        text = open(os.path.join(ROOT, path), encoding="utf-8").read()
    except OSError:
        return []
    return re.findall(r"""\b(?:it|test)(?:\.skip|\.only)?\(\s*["'`]([^"'`]+)["'`]""", text)


def page_title(path: str) -> str:
    try:
        text = open(os.path.join(ROOT, path), encoding="utf-8").read()
    except OSError:
        return ""
    m = re.search(r'metadata[^=]*=\s*\{\s*title:\s*"([^"]+)"', text) or re.search(r'title="([^"]+)"', text)
    return m.group(1) if m else ""


def main() -> int:
    src = git_files("src")
    extra = git_files("scripts", "tests", "Dockerfile", "Dockerfile.dev", "docker-compose.yml", "docker-entrypoint.sh",
                      "playwright.config.ts", "playwright.lightpanda.config.ts", "e2e.config.ts")
    owners: dict[str, str] = {}
    missing = []
    for f in src:
        d = classify(f, RULES)
        if d is None:
            missing.append(f)
        else:
            owners[f] = d
    if missing:
        print("UNASSIGNED src files:\n  " + "\n  ".join(missing), file=sys.stderr)
        return 1
    for f in extra:
        if f in TEST_SUITES:
            owners[f] = TEST_SUITES[f]
            continue
        d = classify(f, EXTRA_RULES)
        if d:
            owners[f] = d

    by_domain: dict[str, list[str]] = defaultdict(list)
    for f, d in owners.items():
        by_domain[d].append(f)

    ba_routes = []
    ba_file = os.path.join(ROOT, "docs/rewrite/parity/better-auth-endpoints.txt")
    if os.path.exists(ba_file):
        for line in open(ba_file, encoding="utf-8"):
            line = line.strip()
            if line:
                ba_routes.append(line)

    out_dir = os.path.join(ROOT, "docs/rewrite/parity")
    os.makedirs(out_dir, exist_ok=True)

    # ---- OWNERSHIP.md
    lines = [
        "# Ownership map",
        "",
        "GENERATED by `python3 -I tools/rewrite/ownership.py` — do not edit by hand.",
        "Every file under `src/` is assigned to exactly one domain (the script fails",
        "otherwise). The owning domain ports the file's behaviour; other domains read",
        "it as reference only. Shared infrastructure is `foundation` and is already",
        "ported (or has a contract) in `internal/*` / `web/src/{lib,components/ui,app}`.",
        "",
        "| Domain | Go package | Web | Files |",
        "| --- | --- | --- | --- |",
    ]
    for d in DOMAINS:
        lines.append(f"| {d} | `{GO_PACKAGE[d]}` | `{WEB_DIR[d]}` | {len(by_domain[d])} |")
    lines += ["", "## Pages (SPA routes)", "", "| Path | Next source | Domain |", "| --- | --- | --- |"]
    for f in sorted(x for x in src if x.endswith("/page.tsx")):
        lines.append(f"| `{next_route(f)}` | `{f}` | {owners[f]} |")
    lines += ["", "## Route handlers (HTTP API)", "", "| Methods | Path | Next source | Domain |", "| --- | --- | --- | --- |"]
    for f in sorted(x for x in src if re.search(r"/route\.(ts|go)$", x)):
        lines.append(f"| {', '.join(http_methods(f))} | `{next_route(f)}` | `{f}` | {owners[f]} |")
    if ba_routes:
        lines += ["", "## Better Auth endpoints (`/api/auth/[...all]`)", "",
                  "Enumerated from `auth.api` of the real `src/lib/auth/auth.ts` config.", "",
                  "| Endpoint | Domain |", "| --- | --- |"]
        for r in ba_routes:
            path = r.split(" ")[1]
            d = "auth-federation" if AUTH_FEDERATION_AUTH_PATHS.search(path) else "auth-core"
            lines.append(f"| `{r}` | {d} |")
    lines += ["", "## All files", "", "| File | Domain |", "| --- | --- |"]
    for f in sorted(owners):
        lines.append(f"| `{f}` | {owners[f]} |")
    open(os.path.join(out_dir, "OWNERSHIP.md"), "w", encoding="utf-8").write("\n".join(lines) + "\n")

    # ---- per-domain inventories
    for d in DOMAINS:
        files = sorted(by_domain[d])
        L = [f"# Parity inventory: {d}", "",
             "GENERATED skeleton (`python3 -I tools/rewrite/ownership.py`). Regenerating",
             "overwrites everything ABOVE the `<!-- domain notes -->` marker; keep your",
             "checklist progress and notes BELOW it.", "",
             f"- Go package: `{GO_PACKAGE[d]}`",
             f"- Web: `{WEB_DIR[d]}`",
             "- Contract: `docs/rewrite/ARCHITECTURE.md`", ""]
        pages = [f for f in files if f.endswith("/page.tsx")]
        if pages:
            L += ["## Pages", "", "| Route | Source | Title/heading hint |", "| --- | --- | --- |"]
            for f in pages:
                L.append(f"| `{next_route(f)}` | `{f}` | {page_title(f)} |")
            L.append("")
        routes = [f for f in files if re.search(r"/route\.(ts|go)$", f)]
        if routes:
            L += ["## HTTP routes", "", "| Methods | Path | Source |", "| --- | --- | --- |"]
            for f in routes:
                L.append(f"| {', '.join(http_methods(f))} | `{next_route(f)}` | `{f}` |")
            L.append("")
        if d in ("auth-core", "auth-federation") and ba_routes:
            L += ["## Better Auth endpoints", ""]
            for r in ba_routes:
                path = r.split(" ")[1]
                owner = "auth-federation" if AUTH_FEDERATION_AUTH_PATHS.search(path) else "auth-core"
                if owner == d:
                    L.append(f"- [ ] `{r}`")
            L.append("")
        actions = [f for f in files if f.startswith("src/server/actions/") and not ".test." in f]
        if actions:
            L += ["## Server actions (→ `/api/app/<domain>/...` JSON endpoints)", ""]
            for f in actions:
                L.append(f"- `{f}`")
                for e in exports(f):
                    L.append(f"  - [ ] `{e}`")
            L.append("")
        services = [f for f in files if (f.startswith("src/server/services/") or f.startswith("src/lib/") or f.startswith("src/server/repositories/") or f.startswith("src/mcp/") or f.startswith("src/db/")) and ".test." not in f and not f.endswith(".sql") and not f.endswith(".json")]
        if services:
            L += ["## Services and libraries (exports)", ""]
            for f in services:
                ex = exports(f)
                L.append(f"- `{f}`" + (f": {', '.join('`'+e+'`' for e in ex)}" if ex else ""))
            L.append("")
        ui = [f for f in files if f.endswith(".tsx") and not f.endswith("/page.tsx") and ".test." not in f]
        if ui:
            L += ["## UI components", ""] + [f"- `{f}`" for f in ui] + [""]
        tests = [f for f in files if ".test." in f]
        if tests:
            L += ["## Unit/integration tests to port (Go `_test.go` or web vitest)", ""]
            for f in tests:
                cases = test_cases(f)
                L.append(f"- `{f}` ({len(cases)} cases)")
                for c in cases:
                    L.append(f"  - [ ] {c}")
            L.append("")
        suites = [f for f, o in TEST_SUITES.items() if o == d]
        if suites:
            L += ["## Acceptance suites primarily exercising this domain", "",
                  "(ALL suites must pass against the Go server; these are the ones to watch.)", ""]
            for f in suites:
                cases = test_cases(f)
                L.append(f"- `{f}` ({len(cases)} tests)")
                for c in cases:
                    L.append(f"  - [ ] {c}")
            L.append("")
        other = [f for f in files if f not in pages + routes + actions + services + ui + tests and f not in suites]
        if other:
            L += ["## Other files", ""] + [f"- `{f}`" for f in other] + [""]
        marker = "<!-- domain notes -->"
        path = os.path.join(out_dir, f"{d}.md")
        notes = f"{marker}\n\n## Notes and progress\n\n_Domain agent: record decisions, deviations and verification here._\n"
        if os.path.exists(path):
            existing = open(path, encoding="utf-8").read()
            if marker in existing:
                notes = existing[existing.index(marker):]
        open(path, "w", encoding="utf-8").write("\n".join(L) + "\n" + notes)

    total = len([f for f in owners if f.startswith("src/")])
    print(f"assigned {total}/{len(src)} src files; wrote {len(DOMAINS)} inventories + OWNERSHIP.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
