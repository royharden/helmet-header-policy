import helmet from "helmet";

export const HEADER_NAME = "Content-Security-Policy";
export const EXPECTED_HEADER = "default-src 'self';object-src 'none'";

export function createPolicyMiddleware() {
  return helmet.contentSecurityPolicy({
    useDefaults: false,
    directives: { defaultSrc: ["'self'"], objectSrc: ["'none'"] },
  });
}

// Deliberately narrow: this checks the demonstration's two-directive contract.
// It is not a general CSP parser or a comprehensive security assessment.
export function checkPolicy(header) {
  if (typeof header !== "string" || !header.trim()) {
    throw new Error("Missing policy");
  }
  const directives = new Map();
  for (const segment of header.split(";")) {
    const [name, ...values] = segment.trim().split(/\s+/);
    if (!name) throw new Error("Empty directive");
    if (directives.has(name)) throw new Error(`Duplicate directive: ${name}`);
    if (values.some((value) => value === "'unsafe-inline'" || value === "unsafe-inline")) {
      throw new Error("unsafe-inline forbidden");
    }
    directives.set(name, values);
  }
  for (const [name, expected] of [["default-src", "'self'"], ["object-src", "'none'"]]) {
    if (!directives.has(name)) throw new Error(`Missing directive: ${name}`);
    const values = directives.get(name);
    if (values.length !== 1 || values[0] !== expected) {
      throw new Error(`Unexpected value: ${name}`);
    }
  }
  if (directives.size !== 2) throw new Error("Unexpected directive");
  return directives;
}
