// Generates auth-core Go test fixtures from the real better-auth 1.7.25 code
// (symmetricEncrypt/Decrypt for TOTP secrets + backup codes, the TOTP URI,
// HOTP codes and the email-verification JWT).
// Run from a checkout with node_modules:
//   node internal/app/authcore/testdata/gen-fixtures.mjs > internal/app/authcore/testdata/fixtures.json
// It also verifies Go-produced ciphertexts passed via GO_CIPHERTEXT.
import { realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const betterAuthDir = realpathSync(join(process.cwd(), "node_modules/better-auth"));
const bauthRequire = createRequire(join(betterAuthDir, "package.json"));
const imp = (spec) => import(pathToFileURL(bauthRequire.resolve(spec)).href);

const { symmetricEncrypt, symmetricDecrypt } = await import("better-auth/crypto");
const { createEmailVerificationToken } = await import("better-auth/api");
const { createOTP } = await imp("@better-auth/utils/otp");
const { createHMAC } = await imp("@better-auth/utils/hmac");

const secret = "fixture-secret-0123456789abcdefghijklmnopqrstuvwxyz";
const totpSecret = "AbCdEfGhIjKlMnOpQrStUvWxYz012345";
const out = {
  secret,
  totpSecret,
  encryptedTotpSecret: await symmetricEncrypt({ key: secret, data: totpSecret }),
  encryptedBackupCodes: await symmetricEncrypt({
    key: secret,
    data: JSON.stringify(["abcde-12345", "ZYXWV-98765"]),
  }),
  totpURI: createOTP(totpSecret, { digits: 6, period: 30 }).url("DingoDocs", "admin@dingodocs.local"),
  hotp: [],
  trustHmac: await createHMAC("SHA-256", "base64urlnopad").sign(secret, "user-1!trust-device-abc"),
  verifyToken: await createEmailVerificationToken(secret, "Person@Example.com", undefined, 3600, { userId: "u1" }),
};
for (const counter of [0, 1, 59, 1234567]) {
  out.hotp.push({ counter, code: await createOTP(totpSecret).hotp(counter) });
}
if (process.env.GO_CIPHERTEXT) {
  out.goDecrypted = await symmetricDecrypt({ key: secret, data: process.env.GO_CIPHERTEXT });
}
console.log(JSON.stringify(out, null, 2));
