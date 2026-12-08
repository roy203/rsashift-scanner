# RSAShift Scanner — Rough Idea for PDD

**Project:** RSAShift Scanner  
**Repository:** https://github.com/roy203/rsashift-scanner  
**Website:** https://rsashift.com  
**Repository visibility:** Public  
**License:** Apache License 2.0  
**Document status:** Initial product concept; input to the PDD workflow, not an approved design or implementation plan.  
**Version:** 0.1

## 1. Vision

Build an open-source, developer-first tool that scans a software repository and assesses its cryptographic resilience, with particular emphasis on post-quantum readiness. Make cryptographic risks visible, measurable, understandable, and actionable before they become costly migration problems.

The central idea is to provide a repository-level cryptographic resilience score, backed by a transparent inventory of cryptographic assets, evidence of findings, risk explanations, and practical remediation or migration guidance. A developer should be able to use the scanner on their own code with minimal setup and integrate it into routine development workflows.

Our ambition is to make RSAShift Scanner a trusted open-source reference for assessing repository-level cryptographic resilience, analogous in developer experience to general repository security scorecards but specialized in cryptography and migration readiness. This is an ambition, not a claim that the tool is already an industry standard.

## 2. Problem and motivation

Software depends on cryptography in many places: authentication, digital signatures, TLS, key exchange, encrypted storage, tokens, certificates, software signing, and third-party libraries. These uses are often dispersed across source code, configuration, dependencies, infrastructure definitions, and external services. Many organizations do not have a complete inventory of their cryptographic assets or an efficient way to prioritize migration.

There are three distinct concerns:

- **Present-day cryptographic security:** obsolete algorithms, weak key sizes, insecure modes, poor randomness, unsafe key handling, and incorrect implementation practices can create real vulnerabilities today.
- **Post-quantum readiness:** sufficiently capable fault-tolerant quantum computers could threaten widely used public-key schemes such as RSA and elliptic-curve cryptography. Long-lived confidential data may warrant earlier attention because of harvest-now-decrypt-later risks. Transition urgency depends on use case, data lifetime, and applicable requirements.
- **Cryptographic agility:** even when cryptography is secure today, tightly coupled implementations, rigid protocol assumptions, and poor asset visibility can make future algorithm or provider changes difficult.

Advances in AI may accelerate research, code analysis, or discovery of implementation weaknesses. However, RSAShift must not claim that AI can currently break correctly implemented RSA-2048 or predict a date when RSA will be broken. AI-related threats should be discussed only with evidence and distinguished from quantum threats and ordinary implementation vulnerabilities. The scanner is not intended to measure a repository's resistance to hypothetical, unproven cryptanalytic breakthroughs.

## 3. Target users

- Individual developers and open-source maintainers who want a quick assessment of their code.
- Software engineering, application security, DevSecOps, and platform teams that want repeatable cryptographic inventory and policy checks.
- Security architects and migration teams that need evidence to prioritize post-quantum transition work.
- Organizations preparing for changing cryptographic requirements, including regulated and security-sensitive environments.

The initial user is a developer or maintainer with an authorized repository and limited time. The tool should provide useful results without requiring enterprise infrastructure, an account, or an AI service.

## 4. Product experience

A user should be able to point the scanner at a local repository, or explicitly request scanning of a public GitHub repository. The scanner analyzes the repository as data, without executing its code, and returns:

1. A summary of detected cryptographic assets and their purposes where inferable.
2. A repository-level cryptographic resilience assessment and category-level breakdown.
3. A prioritized list of findings with severity, confidence, source location, and supporting evidence.
4. An explanation of why each finding matters today or for future migration.
5. Practical remediation and migration suggestions appropriate to the context.
6. Clear reporting of unsupported languages, unscanned files, unknown assets, and assessment limitations.
7. Machine-readable output suitable for CI, automation, and integration with other security tools.

Illustrative CLI experience (names and interfaces are proposals, not existing functionality):

```bash
rsashift scan .
rsashift scan https://github.com/owner/repository
rsashift scan . --format json
```

A later GitHub Action should let maintainers track their own repositories over time, surface findings in pull requests or security tooling, and optionally enforce documented policies. An opt-in README badge could expose a score or assessment status tied to a particular scan and policy version. A future website integration may allow visitors to submit public repository URLs and obtain a scan report.

## 5. What the scanner should discover

The product should ultimately identify cryptographic usage across source code, relevant configuration, dependency manifests and lockfiles, certificate/key metadata, and other repository artifacts where analysis is safe and meaningful. The PDD should determine what is feasible in each release.

| Discovery area | Examples | Assessment considerations |
| --- | --- | --- |
| Public-key cryptography | RSA, ECC, ECDSA, ECDH, DSA, finite-field DH | Algorithm, purpose, parameters, present-day policy and post-quantum exposure |
| Post-quantum cryptography | ML-KEM, ML-DSA, SLH-DSA, hybrid constructions | Correct role, implementation maturity, parameters, protocol context and evidence |
| Symmetric encryption | AES, ChaCha20, DES, 3DES | Key size, mode, authentication, nonce handling and usage context |
| Hashes and MACs | MD5, SHA-1, SHA-2, SHA-3, HMAC | Security purpose; avoid treating non-security checksums as equivalent to security-critical hashing |
| Password and key derivation | Argon2, scrypt, bcrypt, PBKDF2, HKDF | Purpose, parameters, salts and context where detectable |
| TLS and certificates | Protocol versions, cipher settings, certificate algorithms, trust configurations | Distinguish configured intent from actual deployed behavior |
| Keys and randomness | Key generation, embedded key material, RNG APIs, lifecycle indicators | Never reproduce private keys, secrets or sensitive source in reports; identify only necessary metadata |
| Dependencies and providers | OpenSSL, language crypto libraries, SDKs, wrappers | Dependency presence versus actual usage; resolve versions and readiness only where reliable |
| Crypto agility | Abstraction layers, configurable algorithms, provider selection, hard-coded assumptions | Static signals are proxies, not proof of operational agility |

Important distinctions: RSA-2048 may satisfy some current classical-security policies while still being quantum-vulnerable; a larger RSA key does not remove the quantum threat. AES-256 is not automatically safe if misused. ML-KEM is a key-establishment mechanism, not a signature scheme or general drop-in replacement for RSA encryption. A post-quantum library dependency is not proof of a secure or completed migration. Report uncertainty when the usage context cannot be determined.

## 6. Cryptographic Resilience Score (CRS)

A recognizable, understandable repository-level rating is a core product differentiator to explore. The score should describe the **observed repository evidence under a defined policy**, not certify an application or organization as secure.

The working concept is a 0–100 score, possibly accompanied by an A–F grade and a per-category breakdown. The following weights are starting hypotheses for PDD evaluation, not approved rules:

| Candidate dimension | Illustrative weight |
| --- | ---: |
| Post-quantum readiness | 35% |
| Present-day cryptographic security | 25% |
| Cryptographic agility | 20% |
| Dependency/provider readiness | 10% |
| Key management practices observable in the repository | 10% |
| Total | 100% |

The PDD must compare this composite approach with alternatives, such as separate classical-security and quantum-readiness scores, severity-based scoring, and explicit readiness stages. A single score may conceal important risks, so category scores and critical findings should remain visible. Explore grade caps or other non-compensatory rules for critical findings; never let unrelated positive evidence silently cancel a serious issue.

### Scoring requirements

- Open, explainable, reproducible and versioned methodology; same input, scanner version and policy should yield the same substantive result.
- Separate risk/severity from detection confidence, coverage, and missing evidence.
- Define what is measured, how denominators work, what is excluded, and how not-applicable and unknown categories affect a rating.
- No automatic perfect score when no cryptography is detected. Consider an explicit `no assets detected` or `insufficient evidence` state, with coverage information and no grade when evidence is inadequate.
- Do not equate a static repository assessment with runtime security, organization-wide readiness, regulatory compliance, or absence of vulnerabilities.
- Avoid double-counting repeated uses, generated code, dependency references, and correlated findings. Do not reward superficial code changes that merely game the score.
- Distinguish current exploitable weaknesses from future quantum exposure; incorporate migration priority and data sensitivity only where supported by evidence or explicit user context.
- Reports and badges should identify the repository revision, policy version, scanner version and scope. Changes in methodology must be distinguishable from actual changes in code.
- Support documented false-positive handling and policy exceptions; do not silently suppress material findings.

### Illustrative report (fictional)

```text
RSAShift Cryptographic Resilience Assessment
Repository: example/application
Revision: <commit identifier>
Policy: <version>

Cryptographic resilience: 62/100 (Grade C)
Assessment: Migration needed
Coverage/confidence: separately reported

Post-quantum readiness:          40/100
Classical security:              85/100
Cryptographic agility:           55/100
Dependency readiness:            65/100
Key management:                  75/100

Example findings:
- RSA key establishment: post-quantum exposure; current classical policy assessed separately.
- Legacy SHA-1 signature: investigate current-security policy violation.
- Algorithm hard-coded in an authentication component: potential agility concern.

Each finding includes rule ID, evidence location, confidence,
severity, rationale, mitigation guidance, and relevant limitations.

Static source assessment only. Not a security certification.
```

The score above is an illustrative rounded weighted average, not an actual scan result. The PDD must define the real calculation and thresholds using evidence and benchmark results.

## 7. Desired scope and delivery surfaces

### Candidate MVP

- A locally runnable, offline-first CLI with deterministic, read-only static analysis.
- A documented initial language and ecosystem coverage matrix. Python, Java, JavaScript/TypeScript and common configuration formats are candidates; prioritize a credible narrow set over superficial broad coverage.
- A curated initial cryptographic rule catalog with source references, evidence locations, and positive/negative test fixtures.
- Cryptographic inventory, prioritized findings, transparent rating or explicit insufficient-evidence status, coverage, and limitations.
- Human-readable output and a stable versioned machine-readable report.
- Installation documentation, security policy, contribution guidance, and reproducible tests.
- Basic CI integration for scanning checked-out code; determine whether a distributable GitHub Action belongs in MVP or the next release.

### Subsequent candidates

- Public repository URL scanning with safe acquisition and strict resource budgets.
- GitHub Action, SARIF integration, opt-in README badges, CycloneDX-compatible Cryptography Bill of Materials (CBOM) export, and release distribution (e.g., PyPI if Python is selected).
- Broader languages, ecosystems, configuration files, transitive dependency intelligence, certificate parsing, and richer semantic analysis.
- Policy profiles, baseline comparison, change tracking, and migration prioritization.
- Public website scanning via an isolated backend with rate limits and consent-based publication.
- Optional AI-assisted explanations or ambiguous-context analysis, separately labeled and never required for reproducible core results. Any AI integration must address source confidentiality, prompt injection and verification of recommendations.

### Explicit non-goals for initial releases

- A general-purpose SAST, secret scanner, penetration testing platform, or comprehensive software supply-chain scanner.
- Executing, building, testing, installing dependencies of, or exploiting target repositories.
- Breaking RSA, extracting private keys, attacking live systems, or performing unauthorized scanning.
- Automatically rewriting cryptographic code or recommending blind algorithm substitutions without protocol context and human review.
- Guaranteeing that a repository is quantum-safe, breach-proof, or compliant with any standard.
- Launching the full commercial enterprise platform, hosted multi-tenant scanner, or private-repository ingestion before the core scanner is trustworthy.

## 8. Architecture hypotheses and design principles

The following is a conceptual flow, not a prescribed implementation:

```mermaid
flowchart TD
    A[Authorized local checkout or public repository] --> B[Safe file discovery and scope control]
    B --> C[Language and artifact analyzers]
    C --> D[Normalized cryptographic inventory and evidence]
    D --> E[Versioned policy and risk evaluation]
    E --> F[Scoring, coverage and confidence]
    F --> G[Human-readable report and machine-readable exports]
    G --> H[CLI, CI and optional website integration]
```

Prefer deterministic, modular analysis that can run locally without cloud credentials or paid AI calls. Consider syntax-aware or AST-based detection where it improves precision, with carefully bounded pattern matching for appropriate artifacts. Evaluate existing parsing engines, inventory standards and open-source scanners before building replacements. Separate discovery from policy and reporting so rule packs and scoring can evolve independently.

Python is a reasonable implementation candidate but not a settled technical decision. Evaluate packaging, portability, speed, dependency footprint, licensing and maintenance. The existing private CipherProof/RSAShift implementation may contain useful concepts or reusable components (policy evaluation, manifest and reporting), but do not assume its code is suitable for publication. Reuse only after explicit authorization, provenance, dependency-license and sensitive-content review; otherwise implement independently or keep private integrations separate.

## 9. Security, privacy and trust requirements

The scanner itself will process untrusted inputs. Its safety is fundamental to adoption.

- Treat all target repository content, metadata, filenames, configuration, and embedded text as untrusted data, not instructions.
- Never run target code, build scripts, package installers, Git hooks, repository-provided plugins, or commands derived from target content. Do not automatically recurse into submodules or fetch external artifacts.
- Bound file size, total input size, traversal depth, runtime, memory, concurrency and decompression. Define safe handling of symlinks, path traversal, binary files, malformed parsers, generated/vendor content, Git metadata and archives.
- Default to no outbound network or telemetry for local scans. Remote acquisition, vulnerability feeds and updates require explicit, documented network behavior; remote hosting must isolate untrusted scans from credentials and internal services and prevent SSRF and resource abuse.
- Never expose secret values, private keys, access tokens or unnecessary code excerpts. Design redaction, safe error handling and report storage explicitly. Reports for private repositories remain local or inside authorized CI unless a user explicitly opts into a reviewed transfer.
- GitHub integration should use least-privilege permissions; never grant untrusted pull request code access to secrets or write tokens. Avoid unsafe workflow triggers and pin or otherwise verify trusted third-party dependencies.
- Use reproducible releases where practical, dependency and supply-chain checks, documented vulnerability reporting, and tests for malicious inputs.
- Public reports or badges should be opt-in for maintainers where applicable. Do not automatically publish sensitive findings, create unsolicited issues, or scan arbitrary private repositories. Define responsible disclosure and correction procedures for public assessments.

The PDD must produce a threat model covering local execution, CI, repository fetching, report handling, updates, and any future hosted deployment, with release gates for security-critical behaviors.

## 10. Standards and research directions

The PDD should verify current authoritative sources, versions, publication status and applicability before turning guidance into detection or scoring policy. Candidate sources and interoperability targets include:

- NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), and FIPS 205 (SLH-DSA).
- NIST cryptographic transition guidance, including SP 800-131A and IR 8547; verify the latest revision and whether guidance is draft or final.
- CISA, NSA and other authoritative post-quantum migration and cryptographic inventory guidance, where applicable to the target users.
- Relevant protocol and algorithm standards (IETF RFCs, TLS guidance) and official language/library documentation.
- CycloneDX CBOM for cryptographic asset representation; evaluate schema/version and compatibility.
- SARIF for static-analysis results and GitHub code scanning integration; check platform availability and limitations.

Do not treat any standards mapping as proof of compliance. Keep rule provenance and policy versions visible, distinguish normative requirements from recommendations, and define how updates are reviewed and released.

## 11. Competitor and ecosystem research

Investigate existing tools before committing to an implementation approach. Candidates include OpenSSF Scorecard (repository-level security ratings), CBOMkit and related CBOM tooling, PQBlocks Scanner, QScout, general-purpose static analysis frameworks, and relevant commercial cryptographic discovery/migration products. These are leads to verify, not a completed or current competitor analysis.

Compare actual capabilities, licenses, maintenance, language coverage, detection accuracy, scoring transparency, offline usage, integration, export formats, migration recommendations, pricing, and user experience. Determine what can be reused or integrated, where meaningful gaps exist, and why users would choose RSAShift. The mere existence of a score or a badge is not sufficient differentiation.

Potential differentiators to validate: trustworthy detection, actionable evidence, reproducible and defensible scoring, low-friction adoption, privacy-preserving local scanning, and longitudinal migration tracking.

## 12. Open-source product boundary and adoption

The public repository should contain the scanner, its rules and scoring methodology, documentation, test fixtures, and integrations that are appropriate for open-source distribution. Basic local scanning, meaningful results, and machine-readable reports should not depend on a commercial service.

The longer-term RSAShift ecosystem may connect scanner output to broader organization-level inventory, continuous monitoring, migration planning and verification, and audit evidence. Those are potential integrations, not dependencies of the public scanner or commitments for its MVP. Keep the public and commercial repositories independent; do not expose private architecture, credentials, internal agent workflows, or proprietary material in the public repo. If development planning is stored publicly, review it for publication safety first.

A low-friction CLI, CI integration, helpful reports, public methodology, reproducible benchmark and optional badges can encourage organic adoption. Badges should link to explanatory documentation and clearly communicate scope/freshness rather than implying certification. Avoid misleading marketing claims or artificially inflating scores.

## 13. Quality, benchmarking and success criteria

The scanner should be demonstrably useful and trustworthy before broad promotion. The PDD should define measurable release thresholds and a representative benchmark rather than inventing accuracy numbers or treating a passing unit-test suite as sufficient evidence.

- Build a labeled corpus with positive, negative, ambiguous, and adversarial examples per supported ecosystem and rule family. Include aliases/wrappers, test fixtures, non-security hashes, configuration-only references, comments, unused dependencies, dynamic values, unsupported files and repositories with no detectable crypto.
- Measure precision, recall, false positives/negatives, evidence accuracy, confidence calibration where appropriate, and coverage; publish limitations and benchmark methodology.
- Verify repeatability, score stability, monotonic improvement for validated remediations, non-compensation for severe risks, and clear handling of unknowns and incomplete scans.
- Measure runtime, memory, resource bounds and portability using documented test environments and representative repository sizes.
- Demonstrate that malicious repositories do not execute code, escape scan scope, leak secrets, or defeat defined resource limits.
- Test real-world open-source repositories responsibly, using pinned commits, permission-aware reporting and a disclosure process where necessary. Do not publish sensitive findings merely to market the scanner.
- Validate install-to-first-report experience, CI integration, documentation and remediation usefulness with actual users.

Suggested product adoption metrics include successful scans, repeat usage, active CI integrations, independent contributors, validated migration improvements and user feedback. Define targets after obtaining baseline evidence; any telemetry must respect opt-in privacy and local/offline use.

## 14. Questions the PDD must resolve

1. Who is the initial user, and what is the smallest use case that delivers differentiated value?
2. What is the threat model and precise definition of cryptographic resilience? Which risks are measurable from static repository evidence?
3. Which existing tools, standards and libraries should we reuse, and how do their licenses and capabilities affect our design?
4. Which language, frameworks, cryptographic APIs, artifacts and rule families should be supported first? What will explicitly be unsupported?
5. How should the inventory represent algorithms, use cases, parameters, evidence, dependencies, provenance and unknowns? How should we distinguish a reference from actual usage?
6. What scoring model, policy profiles, severity levels, grade boundaries, unknown handling, coverage metrics, and confidence methodology are defensible and resistant to gaming?
7. How will we distinguish classical weaknesses, future quantum exposure, cryptographic agility indicators, and operational issues that cannot be assessed statically?
8. What is the safe local and remote repository ingestion design, and how will we verify isolation, resource limits, privacy and least privilege?
9. What are the CLI contract, report schema, exit codes, versioning, baseline/exception behavior and backward-compatibility strategy?
10. What architecture, implementation language, parser strategy, performance constraints and testing approach best satisfy the MVP requirements?
11. How will CBOM, SARIF, GitHub Actions, badges and website integration be phased, secured and validated?
12. What public release, benchmark, documentation and security gates must be met before marketing the product? What is the responsible disclosure process?
13. How should we manage rule updates as standards evolve and avoid false claims about AI, quantum safety, compliance and migration completion?
14. What development phases and dependencies minimize rework, cost and maintenance while preserving future extensibility?

## 15. Instructions for the PDD workflow

Use this file as the initial rough idea for the project. Follow the established PDD SOP in the development environment; locate and read the actual SOP rather than inventing or replacing its process. If the SOP or necessary repository access is unavailable, identify that as a blocker and do not silently substitute another workflow.

The PDD should:

1. Inspect the existing repository and applicable development conventions. Keep the private platform and public scanner boundary explicit.
2. Hone the idea, identify assumptions and uncertainties, compare alternatives, and obtain essential founder decisions only where the established PDD process requires them.
3. Conduct evidence-based research on standards, competitors, detection approaches, scoring, security, privacy, licensing, interoperability and benchmarking. Cite authoritative sources with dates/versions and clearly identify unresolved facts.
4. Produce a detailed design with requirements, non-goals, architecture, data and report contracts, rule model, threat model, scoring methodology, coverage/confidence, validation, performance, packaging, CI and release strategy.
5. Subject the design to an independent critical review if prescribed by the SOP; reconcile findings and document accepted risks or deferred decisions.
6. Produce an implementation plan broken into ordered, testable steps, with dependencies, acceptance criteria, measurable gates, rollback/failure handling where appropriate, and explicitly deferred features.
7. Keep all proposed design choices in this rough idea open to refinement. Preserve the core product goals, evidence-based claims, public/private boundary and security requirements.

**Phase constraint:** This request is for product planning and design only. Do not implement scanner features, publish packages, configure deployment, run production jobs, launch a hosted scanner, or enable autonomous implementation merely because this document exists. Do not create external commitments or incur costs. Follow the existing SOP and stop at the agreed PDD deliverables until implementation is separately authorized.

**Publication constraint:** This document is intended as a local planning input. Do not commit private planning materials or copy internal SOPs into the public repository without a publication review. Public-facing documentation should accurately distinguish available functionality from planned features.

## 16. Definition of success

A developer can scan an authorized repository, understand what cryptography was detected and why it matters, see a defensible resilience assessment or an explicit insufficient-evidence status, and take informed next steps. The assessment is reproducible, transparent, safe to run and honest about its limits. RSAShift Scanner earns trust through measurable accuracy and useful evidence rather than fear-based claims about AI or quantum computing.
