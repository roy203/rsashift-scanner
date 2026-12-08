# Limitations

- **Static only.** RSAShift reads files and never runs them. Runtime choices
  are not seen: negotiated TLS parameters, values loaded from the environment
  or a secret store, plug-ins, and code generated at runtime. When an argument
  cannot be resolved, the finding says so (`unresolved-args`, lower
  confidence, or `insufficient-evidence`).
- **Configuration is intent.** TLS and SSH findings describe what a
  configuration file asks for, not what a server negotiates. Includes are
  recorded but not followed, and defaults are not modelled: an OpenSSH file
  without `KexAlgorithms`, or a `java.security` without
  `jdk.tls.disabledAlgorithms`, produces no finding. A `-algo` entry in an
  OpenSSH list only removes algorithms and is not reported. Apache's `all`
  is read as TLS 1.0–1.3. Terraform `ssl_policy` is assessed for AWS
  `ELBSecurityPolicy-*` names using a table of the predefined policies taken
  from the AWS ELB documentation (`ruleset/aws-elb-policies.yml`, with its
  retrieval date). A name missing from that table is recorded as unresolved
  and produces no TLS finding. Terraform and Kubernetes files are read line by
  line; values built from variables or templates are not resolved.
- **Python, Java, JavaScript and TypeScript for source analysis.** Other languages are listed as
  unsupported in the coverage section. A repository with little supported
  code receives `insufficient-coverage` instead of a grade.
- **Java resolution is local to one file.** RSAShift resolves imports,
  `final` fields, locals assigned once, string concatenation of constants, and
  `initialize`/`init`/`generateSecret` calls on a variable that holds the
  factory result, and the iteration count of a `PBEKeySpec`. A parameter of a
  `private` method is resolved when every call in the file passes the same
  constant. Constants assigned in a branch (or the arms of `a ? x : y`) are
  each reported as a possible value; an unconditional overwrite, or an
  assignment inside a loop that reaches the use, leaves the value unresolved.
  Values passed to non-private methods or between classes, set via
  reflection, or read from configuration are reported as unresolved. Algorithm names chosen by a
  provider at runtime (for example a bare `"AES"`, which SunJCE treats as ECB)
  are recorded as the provider default.
- **JavaScript resolution is module-local.** RSAShift resolves `import` and
  `require` bindings, `const` values, template strings and option objects.
  Declarations are scoped to the nearest function, not the nearest block.
  Values from other modules, dynamic `import()`, bundler aliases and
  `eval` are not resolved. Files that look minified are skipped and counted
  in coverage.
- **Resolution depth.** Constants, aliases, f-strings with constant parts,
  `**kwargs` dictionaries and one-hop wrappers are resolved. Deeper data flow
  across functions and modules is not. In JavaScript/TypeScript a function
  parameter is resolved only when the function is not exported or passed
  around and every call in the same file passes the same constant, and each
  constant branch of a conditional (`a ? 'x' : 'y'`) is reported as a
  possible algorithm.
- **Dependencies.** Each library occurrence states its evidence:
  `declared-dependency` (named in a manifest, so a direct dependency),
  `lockfile-entry` (pinned in a lockfile, which lists direct and transitive
  packages without saying which) or code evidence (observed use). A library
  seen only in manifests or lockfiles is tagged `dependency-only`: its
  presence is inventory, not evidence that the code performs any
  cryptographic operation. Nothing is resolved beyond what the files state,
  and npm workspaces are not followed. A `pnpm-lock.yaml` that uses YAML aliases
  is reported as unparseable rather than expanded.
- **Accuracy evidence.** The published benchmark covers synthetic cases
  written alongside the rules. Accuracy on real repositories has not been
  measured yet (Tier 3 is pending).
- **Score meaning.** The CRS is a prioritisation aid with documented weights
  that are still hypotheses. It is not a certification and makes no claim of
  compliance or quantum safety.
