// Run from the repo root: node internal/app/authcore/testdata/gen-origin-fixtures.mjs > internal/app/authcore/testdata/origin-fixtures.json
import { matchesOriginPattern } from "../../../../node_modules/better-auth/dist/auth/trusted-origins.mjs";
const patterns = ["https://app.example.com","https://*.example.com","*.example.com","http://192.168.*.*:3000","http://localhost:3000","myapp://host/cb","myapp://*","https://app.example.com/","exp://192.168.*.*:*/**","https://*.example.com:*"];
const urls = ["https://app.example.com","https://app.example.com/path?x=1","https://a.example.com","https://a.b.example.com","https://example.com","http://a.example.com","https://evil.com","https://a.example.com.evil.com","http://192.168.1.2:3000","http://192.168.attacker.com:3000","http://localhost:3000/x","http://LOCALHOST:3000","https://app.example.com:443/","myapp://host/cb","myapp://host/cb/../evil","myapp://host/cb/sub","myapp://other","exp://192.168.0.5:8081/--/home","/dashboard","//evil.com","not a url","https://a.example.com:8443"];
const out = [];
for (const p of patterns) for (const u of urls) for (const rel of [false,true]) out.push({p,u,rel,m:matchesOriginPattern(u,p,{allowRelativePaths:rel})});
console.log(JSON.stringify(out));
