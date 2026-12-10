// Regenerates testdata/jsdate.json: `new Date(String(value)).getTime()` in
// several time zones, the reference for jsDateParse (jsdate.go).
//   node internal/app/importsexchange/tools/jsdate-golden.mjs > internal/app/importsexchange/testdata/jsdate.json
import { execFileSync } from "node:child_process";

const fixed = [
  "2026-01-01", "2026-01-01T10:00", "2026-01-01T10:00:00", "2026-01-01T10:00:00.5",
  "2026-01-01 10:00", "2026-01-01 10:00:00", "2026-01-01 10:00:00Z", "2026-01-01 10:00:00 +0200",
  "2026-01-01T10:00:00+0000", "2026-01-01T10:00:00+00", "2026-01-01T10:00:00+05:30", "2026-01-01T10:00:00-0930",
  "Thu, 01 Jan 2026 10:00:00 GMT", "Thu, 01 Jan 2026 10:00:00 +0200", "Thu, 01 Jan 2026 10:00:00",
  "Thu Jan 01 2026 10:00:00 GMT+0000 (Coordinated Universal Time)", "Jan 1 2026", "January 1, 2026",
  "1 January 2026", "2026/01/02", "2026/01/02 10:00", "01/02/2026", "1/2/26", "1/2/70", "1/2/2026 3:04 PM",
  "2026-1-1", "2026-02-30", "2026-02-31T00:00:00Z", "2026-13-01", "2026-01-32", "2026", "2026-01",
  "+002026-01-01T00:00:00Z", "-000001-01-01T00:00:00Z", "-000000-01-01T00:00:00Z", "+275760-09-13T00:00:00Z",
  "+275760-09-13T00:00:00.001Z", "2026-01-01T24:00:00Z", "2026-01-01T24:00:01Z", "2026-01-01T10:00:00.1234567Z",
  "2026-01-01T10:00:00z", "1 Jan 2026 10:00 UTC", "2026-01-01T10:00:00 GMT", " 2026-01-01", "2026-01-01 ",
  "Jan 1 2026 10:00 PM", "Jan 1 2026 12:00 AM", "Jan 1 2026 13:00 PM", "10:00 Jan 1 2026",
  "2026-01-01T1:00:00Z", "20260101", "garbage", "", "0", "1", "12", "13", "32", "2026-01-01T10Z", "Mon Jan 01 2026",
  "2026-06-01T10:00:00", "Jun 1 2026 10:00 GMT+0200", "Jun 1 2026 10:00 GMT+2", "Jun 1 2026 10:00 GMT-12345",
  "Jun 1 2026 10:00 (Comment) GMT", "Jun 1 2026 (nested (paren)) 10:00", "2026.01.02", "Sat 2026-01-03",
  "2026-03-08T02:30:00", "2026-11-01T01:30:00", "2026-10-04T02:30:00", "2026-04-05T02:30:00",
  "Jun 1 2026 10:00 EST", "Jun 1 2026 10:00 PDT", "10:00:00.123 1/2/2026", "1/2/2026 10::", "1/2/2026 10:00:00:00",
  "Dec 25, 1995 13:30", "1995-12-17T03:24:00.000+01:00", "Tue Mar 01 2022", "March 7", "7 March",
  "2026-01-01T10:00:00.000+01:00 extra", "-1", "+1", "2026-01-01T10:00:00-00:00", "99/99/99", "12/31/49", "12/31/50",
  "2026 Jan 1", "1 2026 Jan", "Janfoo 1 2026", "foo 1 2026", "foo1 2026", "1/2/2026 +0100", "1/2/2026 10:00 +01:30",
  "1/2/2026 10:00 + ", "1/2/2026 10:00 ut", "1/2/2026 10:00 utc+3", "1/2/2026T10:00", "2026-01-01T10:00:00.Z",
  "2026-01-01T10:00:60Z", "2026-01-01T10:60:00Z", "2026-00-01", "1970-01-01T00:00:00Z", "1969-12-31T23:59:59.999Z",
  "0001-01-01T00:00:00Z", "0000-01-01T00:00:00Z", "١٢/٠٢/٢٠٢٦", "2026-01-01T10:00:00Z ", "\t2026-01-01\n",
];
const zones = ["UTC", "Australia/Sydney", "America/New_York", "Asia/Kolkata"];
const out = { cases: fixed, zones: {} };
for (const zone of zones) {
  const script = `const c=${JSON.stringify(fixed)};process.stdout.write(JSON.stringify(c.map((s)=>{const t=new Date(String(s)).getTime();return Number.isNaN(t)?null:t;})))`;
  out.zones[zone] = JSON.parse(
    execFileSync(process.execPath, ["-e", script], { env: { ...process.env, TZ: zone } }).toString(),
  );
}
process.stdout.write(JSON.stringify(out, null, 1) + "\n");
