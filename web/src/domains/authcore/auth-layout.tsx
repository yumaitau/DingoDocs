// OWNED BY auth-core. Placeholder for the (auth) group layout
// (src/app/(auth)/layout.tsx: artwork panel + form column). auth-core ports
// the real layout here, keeping the export name.
import { Outlet } from "react-router";

export function AuthLayout() {
  return (
    <main className="grid min-h-[100dvh] bg-paper">
      <section className="flex min-h-[100dvh] items-center justify-center bg-[var(--paper)] px-5 py-10 sm:px-10">
        <Outlet />
      </section>
    </main>
  );
}
