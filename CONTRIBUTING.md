# Contributing to Auditum Record

Changes to the Auditum Record specification begin with a concrete cross-implementation interoperability need.

## Core Neutrality Principle

Tier 0 Core (`auditum/1`) is strictly vendor-agnostic and domain-neutral. Application-specific or organization-specific vocabularies MUST live inside reverse-DNS `profiles[]` and `ext["<profile-id>"]` namespaces until at least two independent operational implementations across distinct domains demonstrate a shared Core requirement.

## Coherent Change Requirement

Every normative change MUST update, in one coherent set:

1. `spec/auditum-1.0-draft.md` (RFC 2119/8174 normative text);
2. `schemas/v1/*.schema.json` (JSON Schema Draft 2020-12 contracts);
3. `conformance/jcs-vectors.json`, `conformance/matrix.json`, and generated fixture vectors under `conformance/vectors/`;
4. `docs/` when user-facing semantics or profile contracts change.

## Authoritative Sources

- **JSON Schema Draft 2020-12** (`schemas/v1/`) and **RFC 8785 (JCS)** are the authoritative data contracts. Language-specific types or validation wrappers MUST NOT introduce divergent schema semantics.
- Validation MUST remain strictly offline and deterministic.
- Never rewrite historical dated decisions, conformance evidence, or sealed fixture receipts; supersede them explicitly.
- Keep all public specifications, schemas, examples, and documentation free of private local paths, credentials, internal audit logs, or unverified runtime claims.
