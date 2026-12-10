// Regenerates scanner/testdata/jsonparse.json: JSON.parse results and V8
// SyntaxError messages, the reference for scanner.ParseJSON.
//   node internal/app/importsexchange/tools/jsonparse-golden.mjs > internal/app/importsexchange/scanner/testdata/jsonparse.json
const cases = [
  "", " ", "garbage", "x".repeat(40), "{", "}", "[", "]", ":", ",", "{\"a\":1,}", "[1,2", "[1,]", "[,1]",
  "{\"a\" 1}", "{\"a\":}", "{a:1}", "{'a':1}", "{\"a\":1 \"b\":2}", "nul", "nulx", "tru", "trux", "falsy", "\"abc",
  "\"a\\qb\"", "\"\\u12\"", "\"\\u12G4\"", "\"\\uD83D\\uDE00\"", "\"\\uD83D\"", "\"\\uDE00x\"", "\"a\nb\"", "\"a\tb\"",
  "01", "-", "-a", "1.", "1.e5", "1e", "1e+", "1e1e", "-0", "1E400", "[1,2,3]x", "{\"a\":1}\n,", "{\"a\":1}\r\n\r\n}",
  "é", "€", "😀", "[1, 😀]", "\"é\\é\"", "\"\\😀\"", "{\"organisation\":{\"id\":\"x\"}} extra",
  "NaN", "Infinity", "undefined", "[object Object]", "-Infinity", "{\"a\":[1,{\"b\":tru}]}",
  "{\"long\":\"0123456789abcdef\",x}", "{\"k\":\"0123456789abcdefghij\"}x", "\n\n  {\"a\": 1,\n  \"b\": }",
  "{\"\\u0061\":1}", "[\"a\",\"b\"]", "{\"__proto__\":1}", "\"\\/\\b\\f\\n\\r\\t\"", "[-0.5e-3, 12, 1e2]",
];
const out = cases.map((source) => {
  try {
    return { source, value: JSON.stringify(JSON.parse(source)) };
  } catch (error) {
    return { source, error: error.message };
  }
});
process.stdout.write(JSON.stringify(out, null, 1) + "\n");
