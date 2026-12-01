import assert from "node:assert/strict";
import { test } from "node:test";
import helmet from "helmet";
import { checkPolicy, createPolicyMiddleware, EXPECTED_HEADER, HEADER_NAME } from "./policy.mjs";

function invoke(middleware) {
  // Synthetic Node-style case-insensitive header storage; retain raw calls too.
  const headers = new Map([["x-synthetic-marker", "keep"], ["content-type", "text/plain"]]);
  const before = new Map(headers);
  const writes = [];
  const nextCalls = [];
  const events = [];
  const response = {
    setHeader(name, value) {
      writes.push([name, value]);
      headers.set(name.toLowerCase(), value);
      events.push("setHeader");
      return this;
    },
  };
  middleware(Object.freeze({}), response, (...args) => {
    nextCalls.push(args);
    events.push("next");
  });
  assert.deepEqual(nextCalls, [[]], "next called exactly once without error");
  assert.deepEqual(events, ["setHeader", "next"]);
  assert.equal(writes.length, 1);
  for (const [name, value] of before) assert.equal(headers.get(name), value);
  assert.equal(headers.size, before.size + 1);
  return { header: headers.get(HEADER_NAME.toLowerCase()), writes };
}

test("real Helmet middleware emits the exact narrow policy and preserves unrelated headers", () => {
  const { header, writes } = invoke(createPolicyMiddleware());
  assert.deepEqual(writes, [["Content-Security-Policy", "default-src 'self';object-src 'none'"]]);
  assert.equal(header, EXPECTED_HEADER);
  const directives = checkPolicy(header);
  assert.deepEqual(directives.get("default-src"), ["'self'"]);
  assert.deepEqual(directives.get("object-src"), ["'none'"]);
});

test("negative real middleware fixture missing object-src is rejected", () => {
  const { header } = invoke(helmet.contentSecurityPolicy({
    useDefaults: false,
    directives: { defaultSrc: ["'self'"] },
  }));
  assert.equal(header, "default-src 'self'");
  assert.throws(() => checkPolicy(header), /Missing directive: object-src/);
});

test("unquoted self throws during construction in the installed artifact", () => {
  assert.throws(() => helmet.contentSecurityPolicy({
    useDefaults: false,
    directives: { defaultSrc: ["self"], objectSrc: ["'none'"] },
  }), /self.*should be quoted/);
});

for (const [label, header, error] of [
  ["absent header", undefined, /Missing policy/],
  ["empty header", "", /Missing policy/],
  ["missing default-src", "object-src 'none'", /Missing directive: default-src/],
  ["duplicate object-src", `${EXPECTED_HEADER};object-src 'none'`, /Duplicate directive/],
  ["duplicate default-src", `${EXPECTED_HEADER};default-src 'self'`, /Duplicate directive/],
  ["unsafe-inline", `${EXPECTED_HEADER};script-src 'unsafe-inline'`, /unsafe-inline forbidden/],
  ["unquoted unsafe-inline", `${EXPECTED_HEADER};script-src unsafe-inline`, /unsafe-inline forbidden/],
  ["unquoted self", "default-src self;object-src 'none'", /Unexpected value/],
  ["unquoted none", "default-src 'self';object-src none", /Unexpected value/],
  ["extra source", "default-src 'self' https:;object-src 'none'", /Unexpected value/],
  ["extra directive", `${EXPECTED_HEADER};img-src 'self'`, /Unexpected directive/],
]) {
  test(`local checker rejects ${label}`, () => {
    assert.throws(() => checkPolicy(header), error);
  });
}
