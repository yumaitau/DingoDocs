import { usePageTitle } from "@/lib/head";

/**
 * Temporary page used by domain route stubs until the domain ports the real
 * page. Domain agents replace each `placeholder("...")` with their own lazy
 * module under web/src/domains/<domain>/.
 */
export function placeholder(title: string, owner: string) {
  return async () => ({
    Component: function Placeholder() {
      usePageTitle(title);
      return (
        <div className="px-4 py-6 sm:px-6 lg:px-8">
          <h1 className="text-xl font-semibold tracking-[-0.02em] sm:text-2xl">
            {title}
          </h1>
          <p className="mt-2 text-sm text-slate-600">
            Not yet ported ({owner}).
          </p>
        </div>
      );
    },
  });
}
