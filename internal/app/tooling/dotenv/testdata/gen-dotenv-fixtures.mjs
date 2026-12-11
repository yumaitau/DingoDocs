// Records dotenv 18's default parser (what `import "dotenv/config"` in
// src/db/seeds/index.ts used) for dotenv_test.go. Run from the repo root:
//   node internal/app/tooling/dotenv/testdata/gen-dotenv-fixtures.mjs
import { createRequire } from "node:module";
import { writeFileSync } from "node:fs";

const require = createRequire(import.meta.url);
const dotenv = require(`${process.cwd()}/node_modules/dotenv`);
const inputs = [
  "A=1\nB=two\n",
  "export C=3\n  D = spaced value  \nE=",
  "# comment\nF=x # trailing comment\nG=x#nospace\n",
  "H='single # not comment'\nI=\"double\\nnewline\\rcr\"\nJ=`back tick`\n",
  "K=\"multi\nline\"\nL='keep \\n literal'\n",
  "M=a\r\nN=b\rO=c\n",
  "P: colon value\nQ:nocolonspace\n",
  "dotted.key=1\ndash-key=2\nunder_score=3\n",
  'R="unterminated\nS=after\n',
  "T=\"escaped \\\" quote\"\nU='it''s'\n",
  "V=first\nV=second\n",
  "W= \"  padded  \" \nX=  'q'  # c\n",
  'Y="a"b\nZ=a"b"\n',
  "export\nexport AA=1\nBB==eq\n",
  "DATABASE_URL=postgres://u:p@127.0.0.1:5432/db?sslmode=disable\n",
  "CC=\"\"\nDD=''\nEE=#hash\n",
];
const cases = inputs.map((input) => ({ input, parsed: dotenv.parse(input) }));
writeFileSync(
  new URL("./dotenv-cases.json", import.meta.url),
  `${JSON.stringify(cases, null, 2)}\n`,
);
