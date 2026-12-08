# Rule authoring

Detection rules live in `src/rsashift/ruleset/rules/<language>/<family>.yml`
and are validated by `rsashift rules validate`. The schema is exported with
`rsashift schema export --kind rule`.

```yaml
- id: RS-PY-HASHLIB-MD5
  title: MD5 via hashlib
  analyzers: [python]
  match:
    calls: [hashlib.md5]          # fully qualified; aliases are resolved
  asset:
    asset_type: algorithm
    primitive: MD5
    functions: [hash]
    library: python-stdlib
  params:                          # optional argument extraction
    - {name: key_size, position: 0, keyword: bits}
    - {name: mode, position: 1, keyword: mode, map: {MODE_ECB: ECB}}
    - {name: static_iv, position: 2, keyword: iv, presence: static}
  cwe: [CWE-328]
  tests:
    positive: [tests/fixtures/rules/python/hashlib_pos.py]
    negative: [tests/fixtures/rules/python/hashlib_neg.py]
```

- `presence: static` records that an argument is hard-coded without copying
  its value into the report.
- Calls on instances resolve to the class: `AESGCM(key).encrypt(...)` and
  `aead = AESGCM(key); aead.encrypt(...)` both match
  `...aead.AESGCM.encrypt`.
- Positive fixtures mark each expected detection with a trailing comment
  `# rsashift-expect: RULE-ID`. Negative fixtures must produce no detection
  for the rule.
- Regular expressions anywhere in the codebase must not contain nested
  unbounded quantifiers. `tests/test_lints.py` enforces this.

## Java rules

Java rules (`analyzers: [java]`) name an API by fully qualified class plus
member: `javax.crypto.Cipher.getInstance` for a static factory, and
`java.security.SecureRandom.<init>` for a constructor. The algorithm string
selects the asset through `match.arg_values`. A three-part transformation
such as `AES/ECB/PKCS5Padding` is split. The algorithm selects the asset, the
mode is recorded only for block ciphers, and the padding is normalised. A
parameter with `keyword` names a method on the object the factory returned:

```yaml
params:
  - {name: key_size, position: 0, keyword: initialize}   # kpg.initialize(2048)
  - {name: static_iv, position: 2, keyword: init, presence: static}
```

Numeric parameters (`key_size`, `iterations`) accept only integers, and
other parameters accept only strings. So `initialize(new
ECGenParameterSpec("secp256r1"))` fills `curve`, not `key_size`. Java fixtures
mark expectations with `// rsashift-expect: RULE-ID`, and inline ignores use
`// rsashift: ignore ID reason="..."`.

## JavaScript and TypeScript rules

JS rules (`analyzers: [javascript]`) name an API by module plus member path:
`crypto.createCipheriv`, `crypto.subtle.generateKey`,
`node-forge.pki.rsa.generateKeyPair` or `@noble/curves/ed25519.ed25519.sign`.
Module names drop a `node:` prefix and a `.js` suffix. `window.`,
`globalThis.` and `self.` prefixes are dropped. In an argument slot
`(position, keyword)`, if the argument is an object literal, `keyword` names
its property. Otherwise the argument itself is the value. A property whose
value is `{name: ...}` evaluates to that name (WebCrypto `hash`).

After changing rules, regenerate the benchmark (`uv run python -m bench run`)
and, if report hashes change, the determinism golden file (see
[bench/README.md](../bench/README.md)).
