# Contract fixtures

`plan-document.blast.json` is a `blast.document/v2` document that carries every field of a
Terraform plan (`changes[]`, `plan`) and a finding's `partialDigest`. Those fields are
optional, and a reader drops the properties it does not know, so a copy of the engine that
is behind loses them without an error.

A project that carries its own copy of the engine (the ArkWarden Cloud) copies this file
and asserts that reading it gives the same document back:

```ts
assert.deepStrictEqual(parseDocument(fixture), fixture);
```

`tests/contract.test.ts` holds the engine here to the same, and fails when the schema gains
a field of a change or a plan root that the fixture does not show.
