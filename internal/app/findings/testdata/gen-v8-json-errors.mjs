// Regenerates v8-json-errors.json (JSON.parse messages and validateRiskMatrix
// TypeErrors as Node reports them). Run: node internal/app/findings/testdata/gen-v8-json-errors.mjs
import { writeFileSync } from "node:fs";
const parse = [
  "",
  "  ",
  "x",
  "not json",
  "{",
  '{"a"',
  '{"a":',
  '{"a":1',
  '{"a":1,',
  '{"a":1,}',
  '{"a" 1}',
  '{"a":}',
  "{,}",
  "{a:1}",
  "[",
  "[1",
  "[1,",
  "[1,]",
  "[1 2]",
  "[1,2",
  '"abc',
  '"a\\q"',
  '"a\u0001"',
  '"\\u12"',
  '"\\',
  "-",
  "-a",
  "1e",
  "1e+",
  "1.",
  "01",
  "1 2",
  '{"a":1}{',
  "true false",
  "tru",
  "trux",
  "nul",
  "nulx",
  "f",
  "NaN",
  "Infinity",
  "undefined",
  "-Infinity",
  "[object Object]",
  "é",
  "xéééééééééééééééééééééé",
  "😀abc",
  "\n\n {x",
  "\r\nx\nab",
  '"éééééééééééé" x',
  "oops this is a long invalid json payload value here",
  '{"likelihood":[{"key":"likely","label":"Likely"}],"impact":[{"key":"major","label":"Major"}],"ratings":[x]}',
  '{"a":[1,2,{"b":nul}]}',
  "[aaaaaaaaaaaaaaaaaaaa#bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
  '{"a":1}',
  "[]",
  '"ok"',
  " 1.5e-3 ",
];
function validateRiskMatrix(definition) {
  if (!definition.likelihood.length || !definition.impact.length)
    throw new Error("Risk matrix requires likelihood and impact axes");
  const likelihood = new Set(definition.likelihood.map((item) => item.key));
  const impact = new Set(definition.impact.map((item) => item.key));
  for (const item of [...definition.likelihood, ...definition.impact]) {
    if (!item.key.trim() || !item.label.trim())
      throw new Error("Risk matrix entries require accessible text labels");
  }
  for (const rating of definition.ratings) {
    if (!likelihood.has(rating.likelihood) || !impact.has(rating.impact))
      throw new Error("Risk matrix rating references an unknown axis value");
    if (!rating.label.trim() || !/^#[0-9a-f]{6}$/i.test(rating.colour))
      throw new Error("Risk ratings require a text label and six-digit colour");
  }
}
const L = '{"key":"likely","label":"Likely"}',
  I = '{"key":"major","label":"Major"}';
const R = (x) => `{"likelihood":[${L}],"impact":[${I}],"ratings":${x}}`;
const matrices = [
  "null",
  "5",
  "[]",
  '"s"',
  "{}",
  "true",
  `{"likelihood":[${L}]}`,
  `{"likelihood":[${L}],"impact":[${I}]}`,
  `{"likelihood":5,"impact":[1]}`,
  `{"likelihood":"ab","impact":[${I}]}`,
  `{"likelihood":[${L}],"impact":"ab"}`,
  `{"likelihood":[{"label":"A"}],"impact":[${I}]}`,
  `{"likelihood":[{"key":1,"label":"A"}],"impact":[${I}]}`,
  `{"likelihood":[1],"impact":[${I}]}`,
  `{"likelihood":[null],"impact":[${I}]}`,
  `{"likelihood":[{"key":" ","label":"A"}],"impact":[${I}]}`,
  `{"likelihood":[{"key":"a","label":"\u00a0"}],"impact":[${I}]}`,
  `{"likelihood":[{"key":"a"}],"impact":[${I}]}`,
  R("5"),
  R("null"),
  R("[]"),
  R('"ab"'),
  R("[null]"),
  R("[1]"),
  R('[{"likelihood":"likely","impact":"major"}]'),
  R(
    '[{"likelihood":"likely","impact":"other","label":"x","colour":"#000000"}]',
  ),
  R('[{"likelihood":"likely","impact":"major","label":5,"colour":"#000000"}]'),
  R('[{"likelihood":"likely","impact":"major","label":"High","colour":"red"}]'),
  R(
    '[{"likelihood":"likely","impact":"major","label":"High","colour":"#DC2626"}]',
  ),
];
const out = { parse: [], matrix: [] };
for (const text of parse) {
  let message = null;
  try {
    JSON.parse(text);
  } catch (e) {
    message = e.message;
  }
  out.parse.push({ text, message });
}
for (const text of matrices) {
  let message = null;
  try {
    validateRiskMatrix(JSON.parse(text));
  } catch (e) {
    message = e.message;
  }
  out.matrix.push({ text, message });
}
writeFileSync(
  new URL("./v8-json-errors.json", import.meta.url),
  `${JSON.stringify(out, null, 2)}\n`,
);
