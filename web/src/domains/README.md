# Domain UI

One directory per domain; only the owning agent edits it. See
`docs/rewrite/ARCHITECTURE.md` §9. Cross-domain UI is limited to the
contracts checked by `web/src/app/contracts.test.ts`:

- `platform/shells.tsx`: `AppShell`, `ClientPortalShell`
- `authcore/auth-layout.tsx`: `AuthLayout`
- `<owner>/workspace.tsx`: engagement workspace sections
  (`WorkspaceSectionProps` from `@/lib/workspace`)

Shared building blocks live in `web/src/components/ui` and `web/src/lib`
(foundation). If you need a new shared component, keep a local copy in your
domain and note it in your parity file; the integrator will promote it.
