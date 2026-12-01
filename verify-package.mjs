import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import helmet from "helmet";

const readJson = (path) => JSON.parse(readFileSync(path, "utf8"));
const installed = readJson(new URL("./node_modules/helmet/package.json", import.meta.url));
const locked = readJson(new URL("./package-lock.json", import.meta.url)).packages["node_modules/helmet"];
assert.equal(installed.name, "helmet");
assert.equal(installed.version, "8.3.0");
assert.equal(installed.repository.url, "git://github.com/helmetjs/helmet.git");
assert.equal(locked.resolved, "https://registry.npmjs.org/helmet/-/helmet-8.3.0.tgz");
assert.equal(locked.integrity, "sha512-Qgpiaws3Sm30Av8Eah6sjMCZZwjlBu+E68rhpCWBshY1lb09HtLwj5GviX0OyQIn+ulUS0iX0AxN5n3tLZzz1w==");
assert.equal(typeof helmet.contentSecurityPolicy, "function");
assert.throws(() => helmet.contentSecurityPolicy({
  useDefaults: false,
  directives: { defaultSrc: ["self"], objectSrc: ["'none'"] },
}), /self.*should be quoted/);
console.log("PASS: installed 8.3.0 identity, registry integrity, exported API and unquoted-self construction gate");
