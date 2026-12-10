// findings routes. OWNED BY findings. The engagement workspace page belongs
// to engagements; findings/evidence sections are exported as components from
// web/src/domains/findings/ and imported by the engagements workspace via
// the slot contract in web/src/domains/README.md.
import { placeholder } from "./placeholder";
import type { DomainRoutes } from "./types";

const owner = "findings";

export const routes: DomainRoutes = [
  {
    path: "/findings-library",
    group: "app",
    lazy: placeholder("Findings library", owner),
  },
];
