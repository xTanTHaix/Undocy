//! Security pillar dossier entries covering taint and cryptographic rules.

use ur_core::Pillar;

use crate::RawDossier;

/// Curated dossiers for `SEC-*` rules.
pub(crate) const ENTRIES: &[RawDossier] = &[
    RawDossier {
        rule_id: "SEC-SQLI-001",
        title: "SQL Injection via Unparameterized Query Construction",
        cwe: Some("CWE-89"),
        pillar: Pillar::Security,
        root_cause: "Untrusted input flows into an SQL command string via concatenation, f-strings, \
                     `.format()`, or `format!()` instead of being bound out-of-band as typed parameters. \
                     Because SQL text and data share one lexical channel, metacharacters such as quotes, \
                     comments, and statement terminators alter the database parser's AST. In Python \
                     DB-API drivers and Rust SQL clients alike, building strings before calling `execute` \
                     defeats driver-level prepared-statement separation.",
        blast_radius: "Arbitrary read, modification, or deletion across every table accessible to the \
                       database role; authentication bypass in login queries; potential privilege \
                       escalation or host command execution when database extensions such as file I/O \
                       or procedural languages are enabled.",
        real_world_casualties: "SQL injection remains one of the most frequent causes of large-scale \
                                web and API data breaches across industries, routinely exposing customer \
                                credentials, personal records, and payment metadata or allowing unauthorized \
                                administrative takeover of internet-facing applications.",
        safe_fix_pattern: "Use parameterized queries (`cursor.execute(\"SELECT ... WHERE id = %s\", (user_id,))` \
                           in Python; bind placeholders such as `$1`/`?` or typed query builders in Rust). \
                           For dynamic identifiers (table names, column names, sort directions) that drivers \
                           cannot parameterize, enforce a strict static allow-list mapping user tokens to \
                           compile-time constant SQL fragments.",
        references: &[
            "https://cwe.mitre.org/data/definitions/89.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html",
        ],
    },
    RawDossier {
        rule_id: "SEC-CMDI-001",
        title: "OS Command Injection via Shell Interpretation",
        cwe: Some("CWE-78"),
        pillar: Pillar::Security,
        root_cause: "Untrusted data reaches an OS process invocation parsed by a command shell \
                     (`sh -c`, `cmd.exe /C`, `os.system`, `subprocess.*(..., shell=True)`, or Rust \
                     `Command::new(\"sh\").arg(\"-c\")`). The shell expands metacharacters (`;`, `|`, \
                     `&&`, `$()`, backticks, redirects, and quoting sequences) before the intended \
                     executable ever sees its arguments. Even partial escaping fails across platform \
                     shells with divergent quoting grammars.",
        blast_radius: "Arbitrary code execution with the full privileges of the application process, \
                       enabling secret exfiltration, lateral movement, persistence installation, \
                       container escape chaining, and destructive filesystem commands.",
        real_world_casualties: "OS command injection in network appliances, build pipelines, backup \
                                wrappers, and web admin consoles is a recurring vector for full-host \
                                compromise, ransomware deployment, and cryptomining outbreaks against \
                                exposed enterprise services.",
        safe_fix_pattern: "Bypass the shell entirely by passing an executable path and an explicit argument \
                           vector (`subprocess.run([exe, \"--flag\", value], shell=False, check=True)` in \
                           Python; `std::process::Command::new(exe).arg(\"--flag\").arg(value)` in Rust). \
                           Validate arguments against allow-lists and reject leading `-` option injection \
                           using `--` when invoking tools that accept user-supplied filenames or patterns.",
        references: &[
            "https://cwe.mitre.org/data/definitions/78.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html",
            "https://docs.python.org/3/library/subprocess.html#security-considerations",
        ],
    },
    RawDossier {
        rule_id: "SEC-PATH-001",
        title: "Path Traversal Outside Intended Root Directory",
        cwe: Some("CWE-22"),
        pillar: Pillar::Security,
        root_cause: "Untrusted path segments are joined to a base directory without canonicalization \
                     and strict containment verification. Relative traversal tokens (`..`), absolute \
                     overrides (`Path.join(\"/base\", \"/etc/passwd\")` discards `/base` in both Python \
                     `os.path.join`/`pathlib` and Rust `Path::join`), mixed Windows/POSIX separators, \
                     symlink indirection, and encoded separators let callers escape the root directory.",
        blast_radius: "Unauthorized read of configuration files, private keys, and credentials; \
                       arbitrary file overwrite leading to code execution (for example writing startup \
                       scripts, templates, or executables); or denial of service via deletion of \
                       critical application state.",
        real_world_casualties: "Path traversal bugs (including 'zip-slip' archive extraction defects and \
                                misconfigured static file handlers) regularly lead to credential theft, \
                                source-code disclosure, and remote code execution across web servers, \
                                CI artifact extractors, and desktop updaters.",
        safe_fix_pattern: "Reject null bytes, absolute paths, and parent-dir segments upfront, then resolve \
                           the canonical base and target (`Path.resolve()` + `is_relative_to(base)` in Python; \
                           `std::fs::canonicalize()` + `starts_with(&canon_base)` in Rust). Be aware of \
                           TOCTOU races with symlinks in shared directories and check archive entry targets \
                           before creating any parent directories or files.",
        references: &[
            "https://cwe.mitre.org/data/definitions/22.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Path_Traversal_Cheat_Sheet.html",
            "https://doc.rust-lang.org/std/path/struct.Path.html#method.join",
        ],
    },
    RawDossier {
        rule_id: "SEC-XSS-001",
        title: "Cross-Site Scripting via Unescaped HTML Output",
        cwe: Some("CWE-79"),
        pillar: Pillar::Security,
        root_cause: "Untrusted text is interpolated directly into HTML, attribute, script, URL, or CSS \
                     contexts without context-appropriate encoding. When markup delimiters (`<`, `>`, \
                     quotes, or `javascript:` URI schemes) are rendered raw, the browser cannot separate \
                     developer templates from attacker-supplied content and executes injected script in \
                     the victim's origin.",
        blast_radius: "Execution of arbitrary JavaScript inside authenticated user sessions, enabling \
                       CSRF-bypassing API actions, theft of non-HttpOnly tokens, credential phishing \
                       overlays, worm-like self-propagation in collaborative apps, and administrative \
                       account takeover.",
        real_world_casualties: "Reflected, stored, and DOM-based XSS vulnerabilities are among the most \
                                common web security findings in bug-bounty programs and enterprise audits, \
                                frequently chained with missing CSP headers or weak session scoping to \
                                hijack user and moderator accounts.",
        safe_fix_pattern: "Use auto-escaping templates everywhere (avoiding `|safe`, `Markup()`, or raw \
                           HTML string concatenation) and apply context-specific encoding for HTML body, \
                           quoted attributes, URLs (restricting schemes to `https://`/`http://`/relative), \
                           and JavaScript literals. Pair strict output encoding with a Content-Security-Policy \
                           and `HttpOnly`/`SameSite` session cookies as defense in depth.",
        references: &[
            "https://cwe.mitre.org/data/definitions/79.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html",
        ],
    },
    RawDossier {
        rule_id: "SEC-DESER-001",
        title: "Insecure Deserialization of Untrusted Data",
        cwe: Some("CWE-502"),
        pillar: Pillar::Security,
        root_cause: "A deserializer that supports arbitrary object reconstruction or executable hooks \
                     (such as Python `pickle`, `marshal`, `shelve`, or unsafe YAML loaders, or dynamic \
                     type-tagged object mappers) processes untrusted bytes. Deserialization executes \
                     constructors, `__reduce__` callables, or gadget chains before application-level \
                     validation logic ever inspects the returned value.",
        blast_radius: "Immediate remote code execution during message parsing, cache hydration, cookie \
                       decoding, or model loading; secondary risks include denial of service via deeply \
                       nested graphs and tampering with authorization objects embedded in serialized state.",
        real_world_casualties: "Insecure deserialization has driven critical remote-code-execution incidents \
                                across enterprise middleware, web session stores, message brokers, and ML \
                                artifact-loading pipelines where binary object streams crossed trust boundaries \
                                without cryptographic authentication or schema restrictions.",
        safe_fix_pattern: "Replace executable object formats with strict data-only formats such as JSON \
                           validated against an explicit schema (or `yaml.safe_load` in Python and typed \
                           `serde` structs with strict unknown-field handling in Rust). Never deserialize \
                           untrusted `pickle` payloads; if an internal format must cross storage boundaries, \
                           switch to a declarative format or authenticate bytes with AEAD/HMAC before \
                           decoding while still avoiding dynamic code-execution deserializers.",
        references: &[
            "https://cwe.mitre.org/data/definitions/502.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html",
            "https://docs.python.org/3/library/pickle.html",
        ],
    },
    RawDossier {
        rule_id: "SEC-SECRET-001",
        title: "Hard-Coded Credential or High-Entropy Secret in Source",
        cwe: Some("CWE-798"),
        pillar: Pillar::Security,
        root_cause: "API keys, cloud tokens, private keys, or passwords are embedded directly in source \
                     files, configuration defaults, or test fixtures. Secrets committed to code persist in \
                     repository history, CI logs, build artifacts, and local clones long after a later \
                     commit attempts to delete the line.",
        blast_radius: "Unauthorized access to cloud infrastructure, payment processors, source repositories, \
                       databases, or signing keys. Automated scanners discover leaked prefixes within \
                       minutes on public repositories and use them for data exfiltration, supply-chain \
                       tampering, or fraudulent compute consumption.",
        real_world_casualties: "Hard-coded credentials and leaked cloud/repository tokens are a perennial \
                                root cause of unauthorized cloud billing spikes, private-repo exfiltration, \
                                and downstream software supply-chain compromises across both open-source and \
                                commercial organizations.",
        safe_fix_pattern: "Load secrets exclusively at runtime from environment variables, OS credential \
                           stores, or dedicated secret managers with short-lived scoped tokens. Remove \
                           already-exposed secrets by rotating and revoking them immediately at the issuer \
                           (deletion from source alone does not restore confidentiality), and enforce \
                           secret-scanning hooks in CI.",
        references: &[
            "https://cwe.mitre.org/data/definitions/798.html",
            "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
        ],
    },
    RawDossier {
        rule_id: "SEC-TIMING-001",
        title: "Non-Constant-Time Secret Comparison (Timing Side Channel)",
        cwe: Some("CWE-208"),
        pillar: Pillar::Security,
        root_cause: "Sensitive values such as HMAC tags, webhook signatures, password digests, or reset \
                     tokens are compared with short-circuiting equality operators (`==` / `!=`). \
                     Standard string and slice comparisons abort at the first differing byte, creating \
                     a measurable latency differential correlated with the matching prefix length. \
                     Compiler optimizations can also reintroduce early exits in naive manual loops.",
        blast_radius: "Remote or local attackers capable of issuing repeated verification requests can \
                       statistically recover expected signatures or secret tokens byte by byte, forging \
                       authenticated webhooks, session tokens, or API requests without knowing the key.",
        real_world_casualties: "Observable timing discrepancies have repeatedly enabled signature-forgery \
                                and authentication-oracle attacks against HMAC verifiers, padding checks, \
                                password-reset endpoints, and cryptographic protocol implementations across \
                                web frameworks and embedded devices.",
        safe_fix_pattern: "Use audited constant-time comparison primitives that process all bytes without \
                           data-dependent early exits (`hmac.compare_digest(actual, expected)` in Python; \
                           constant-time byte comparison such as `subtle::ConstantTimeEq` or HMAC crate \
                           verification APIs in Rust). Ensure both inputs are normalized to the same type \
                           and fixed digest length before comparison, and pair with rate limiting.",
        references: &[
            "https://cwe.mitre.org/data/definitions/208.html",
            "https://docs.python.org/3/library/hmac.html#hmac.compare_digest",
        ],
    },
];
