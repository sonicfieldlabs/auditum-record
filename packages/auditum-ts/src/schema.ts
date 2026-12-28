// Only the bundled, offline v1 keyword subset is evaluated. Never fetch a $ref.
import { schemas } from "./schemas.ts";
import { canonicalizeJcs } from "./jcs.ts";
import { AuditumError, type AuditumErrorCode } from "./errors.ts";

export function instant(s: unknown): string | undefined {
  if (typeof s !== "string" || !pattern(schemas.layer.$defs.rfc3339.pattern).test(s)) return;
  const date = new Date(s.slice(0, 10) + "T00:00:00Z");
  if (!Number.isFinite(date.getTime()) || date.toISOString().slice(0, 10) !== s.slice(0, 10))
    return;
  return s.slice(0, 19) + s.slice(20, -1).padEnd(9, "0");
}
export function audience(s: unknown) {
  return (
    typeof s === "string" && s.length > 0 && [...s].length <= 256 && s !== "*" && s.trim() === s
  );
}
// RFC 3986 generic syntax. Use the platform parser only for a delimited IPv6 literal.
function uri(value: string): boolean {
  const prefix = /^[A-Za-z][A-Za-z0-9+.-]*:/.exec(value);
  if (!prefix) return false;
  let rest = value.slice(prefix[0].length);
  if (
    !rest ||
    /[^A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]|%(?![0-9A-Fa-f]{2})/.test(rest) ||
    rest.indexOf("#") !== rest.lastIndexOf("#")
  )
    return false;
  if (rest.startsWith("//")) {
    const authority = rest.slice(2).split(/[/?#]/, 1)[0]!;
    rest = rest.slice(2 + authority.length);
    const split = authority.lastIndexOf("@");
    if (split >= 0 && /[@\[\]]/.test(authority.slice(0, split))) return false;
    const host = authority.slice(split + 1);
    if (host.startsWith("[")) {
      const bracketed = /^\[([^\]]+)\](?::[0-9]*)?$/.exec(host);
      if (!bracketed) return false;
      const address = bracketed[1]!;
      if (!/^[vV][0-9a-fA-F]+\.[A-Za-z0-9._~:!$&'()*+,;=-]+$/.test(address)) {
        if (!/^[0-9A-Fa-f:.]+$/.test(address)) return false;
        try {
          new URL("http://[" + address + "]/");
        } catch {
          return false;
        }
      }
    } else if (!/^[^:\[\]]*(?::[0-9]*)?$/.test(host)) return false;
  }
  return !/[\[\]]/.test(rest);
}
const patterns = new Map<string, RegExp>();
function pattern(p: string) {
  if (!patterns.has(p)) patterns.set(p, new RegExp(p, "u"));
  return patterns.get(p)!;
}
function matches(v: any, s: any, defs: any): boolean {
  if (typeof s === "boolean") return s;
  if (s.$ref && !matches(v, defs[s.$ref.split("/").pop()], defs)) return false;
  if ((Object.hasOwn(s, "const") && s.const !== v) || (s.enum && !s.enum.includes(v))) return false;
  const t = Array.isArray(v) ? "array" : v === null ? "null" : typeof v;
  if (s.type && (s.type === "integer" ? !Number.isInteger(v) : s.type !== t)) return false;
  if (t === "string") {
    const n = [...v].length;
    if (n < s.minLength || n > s.maxLength || (s.pattern && !pattern(s.pattern).test(v)))
      return false;
    if (s.format === "date-time" && !instant(v)) return false;
    if (s.format === "uri" && !uri(v)) return false;
  }
  if (t === "number" && (v < s.minimum || v > s.maximum || v <= s.exclusiveMinimum)) return false;
  if (t === "array") {
    if (v.length < s.minItems || v.length > s.maxItems) return false;
    if (s.items && !v.every((x: any) => matches(x, s.items, defs))) return false;
    if (s.uniqueItems && new Set(v.map((x: any) => canonicalizeJcs(x))).size !== v.length)
      return false;
  }
  if (t === "object") {
    const has = (k: string) => Object.hasOwn(v, k);
    if (Object.keys(v).length < s.minProperties || (s.required && !s.required.every(has)))
      return false;
    for (const k of Object.keys(s.dependentRequired ?? {}))
      if (has(k) && !s.dependentRequired[k].every(has)) return false;
    for (const k of Object.keys(v)) {
      if (s.propertyNames && !matches(k, s.propertyNames, defs)) return false;
      const child = Object.hasOwn(s.properties ?? {}, k)
        ? s.properties[k]
        : (s.additionalProperties ?? true);
      if (!matches(v[k], child, defs)) return false;
    }
  }
  if (s.if && !matches(v, (matches(v, s.if, defs) ? s.then : s.else) ?? true, defs)) return false;
  return (
    (!s.allOf || s.allOf.every((x: any) => matches(v, x, defs))) &&
    (!s.anyOf || s.anyOf.some((x: any) => matches(v, x, defs)))
  );
}
export function validate(
  v: unknown,
  name: string,
  code: AuditumErrorCode,
  path?: string,
  definition?: string,
) {
  const root = schemas[name];
  if (!matches(v, definition ? root.$defs[definition] : root, root.$defs))
    throw new AuditumError(code, "Invalid " + (definition ?? name) + " schema", { path });
}
