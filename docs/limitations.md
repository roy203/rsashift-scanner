# Limitations

- **Static only.** RSAShift reads files and never runs them. Runtime choices
  are not seen: negotiated TLS parameters, values loaded from the environment
  or a secret store, plug-ins, and code generated at runtime. When an argument
  cannot be resolved, the finding says so (`unresolved-args`, lower
  confidence, or `insufficient-evidence`).
- **Configuration is intent.** TLS findings describe what a configuration file
  asks for, not what a server negotiates.
- **Python and Java for source analysis.** Other languages are listed as
  unsupported in the coverage section. A repository with little supported
  code receives `insufficient-coverage` instead of a grade.
- **Java resolution is local to one file.** RSAShift resolves imports,
  `final` fields, locals assigned once, string concatenation of constants, and
  `initialize`/`init` calls on a variable that holds the factory result.
  Values passed between methods or classes, set via reflection, or read from
  configuration are reported as unresolved. Algorithm names chosen by a
  provider at runtime (for example a bare `"AES"`, which SunJCE treats as ECB)
  are recorded as the provider default.
- **Resolution depth.** Constants, aliases, f-strings with constant parts,
  `**kwargs` dictionaries and one-hop wrappers are resolved. Deeper data flow
  across functions and modules is not.
- **Dependencies.** Only declared direct dependencies are read. Transitive
  dependencies are not resolved, and the library catalogue facts are still
  being verified.
- **Accuracy evidence.** The published benchmark covers synthetic cases
  written alongside the rules. Accuracy on real repositories has not been
  measured yet (Tier 3 is pending).
- **Score meaning.** The CRS is a prioritisation aid with documented weights
  that are still hypotheses. It is not a certification and makes no claim of
  compliance or quantum safety.
