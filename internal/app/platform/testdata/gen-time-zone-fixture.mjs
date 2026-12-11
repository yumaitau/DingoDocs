// Regenerates testdata/format-date-time.json from Node's Intl (the
// reference implementation of src/lib/time-zone.ts formatDateTime).
// Run with the Node version the TS app pins (26.x) whenever ICU changes:
//   node internal/app/platform/testdata/gen-time-zone-fixture.mjs > internal/app/platform/testdata/format-date-time.json
// TestFormatDateTimeMatchesNodeFixture fails until timezones_gen.go agrees.
const zones = ["UTC", ...Intl.supportedValuesOf("timeZone")];
const instants = [
  "2026-01-15T03:04:05.000Z",
  "2026-04-05T15:59:00.000Z",
  "2026-07-01T00:00:00.000Z",
  "2026-10-04T16:30:00.000Z",
  "2026-12-31T23:59:59.999Z",
];
const format = (value, timeZone) =>
  new Intl.DateTimeFormat("en-AU", {
    day: "numeric",
    month: "short",
    year: "numeric",
    hour: "numeric",
    minute: "2-digit",
    timeZone,
    timeZoneName: "short",
  }).format(new Date(value));
const cases = {};
for (const zone of zones) cases[zone] = instants.map((i) => format(i, zone));
process.stdout.write(
  JSON.stringify({ node: process.version, icu: process.versions.icu, instants, cases }, null, 1) + "\n",
);
