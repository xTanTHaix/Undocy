//! Read-only configuration manifest analyzer and drift checker.
//!
//! Parses `pyproject.toml`, `requirements*.txt`, `package.json`, `tsconfig.json` (JSONC),
//! `.env.example`/`.sample`/`.template`, `Dockerfile`, and `docker-compose.yml`/`compose.yml`
//! without reading real `.env*`, `.pem`, or `.key` secret files and without retaining any
//! environment variable values.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use toml::Value as TomlValue;

use crate::graph_ir::{ConfigDriftSummary, ExternalSystem};
use crate::manifest::{DiscoverError, FileAnalysis, display_path, strip_utf8_bom};
use crate::watcher::is_forbidden_env_file;

/// Ubiquitous OS/runtime environment variables excluded from `missing_in_env_example`.
const IGNORED_OS_ENV_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "PWD",
    "CI",
    "NODE_ENV",
    "TERM",
    "LANG",
    "SHELL",
    "APPDATA",
    "LOCALAPPDATA",
    "COMSPEC",
];

/// Common container/runtime infra variables excluded from `unused_in_env_example`.
const COMMON_INFRA_ENV_HINTS: &[&str] = &[
    "HOST",
    "PORT",
    "BIND_HOST",
    "BIND_PORT",
    "DEBUG",
    "LOG_LEVEL",
    "RUST_LOG",
    "RUST_BACKTRACE",
    "NODE_ENV",
    "APP_ENV",
    "ENVIRONMENT",
    "PYTHONUNBUFFERED",
    "PYTHONDONTWRITEBYTECODE",
    "PYTHONPATH",
    "TZ",
    "COMPOSE_PROJECT_NAME",
    "DOCKER_BUILDKIT",
    "POSTGRES_USER",
    "POSTGRES_PASSWORD",
    "POSTGRES_DB",
    "PGUSER",
    "PGPASSWORD",
    "PGDATABASE",
    "PGHOST",
    "PGPORT",
    "MYSQL_ROOT_PASSWORD",
    "MYSQL_DATABASE",
    "MYSQL_USER",
    "MYSQL_PASSWORD",
    "MARIADB_ROOT_PASSWORD",
    "MONGO_INITDB_ROOT_USERNAME",
    "MONGO_INITDB_ROOT_PASSWORD",
    "REDIS_PASSWORD",
    "RABBITMQ_DEFAULT_USER",
    "RABBITMQ_DEFAULT_PASS",
    "MINIO_ROOT_USER",
    "MINIO_ROOT_PASSWORD",
];

/// CLI/test/build/typing packages excluded from `declared_unused_deps`.
const IGNORED_RUNNER_DEPS: &[&str] = &[
    "pytest",
    "ruff",
    "mypy",
    "black",
    "typescript",
    "eslint",
    "prettier",
    "vite",
    "vitest",
    "jest",
    "ts-node",
    "ts_node",
    "tsx",
    "uvicorn",
    "gunicorn",
    "maturin",
];

/// Mapping from normalized Python distribution names to import module aliases.
const PYTHON_IMPORT_ALIASES: &[(&str, &str)] = &[
    ("pyyaml", "yaml"),
    ("pillow", "pil"),
    ("python_dotenv", "dotenv"),
    ("scikit_learn", "sklearn"),
    ("beautifulsoup4", "bs4"),
    ("psycopg2_binary", "psycopg2"),
    ("psycopg_binary", "psycopg"),
    ("opencv_python", "cv2"),
    ("opencv_python_headless", "cv2"),
    ("pyjwt", "jwt"),
    ("python_dateutil", "dateutil"),
    ("python_multipart", "multipart"),
    ("python_magic", "magic"),
    ("pycryptodome", "crypto"),
    ("pycryptodomex", "crypto"),
    ("pyopenssl", "openssl"),
    ("grpcio", "grpc"),
    ("pyzmq", "zmq"),
    ("ruamel_yaml", "ruamel"),
    ("mysqlclient", "mysqldb"),
    ("msgpack_python", "msgpack"),
    ("google_cloud_storage", "google"),
    ("protobuf", "google"),
];

/// Dependency declared in a Python or JavaScript/TypeScript package manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredDep {
    /// Raw declared dependency name without version pins or extras.
    pub name: String,
    /// Normalized lowercase lookup key (`-`/`.` collapsed to `_` for Python; lowercase for JS).
    pub normalized: String,
    /// Ecosystem label (`"python"` or `"js"`).
    pub ecosystem: String,
    /// Workspace-relative POSIX path to the declaring manifest.
    pub file: String,
    /// True for dev, optional, or non-runtime tooling dependencies.
    pub is_dev: bool,
}

/// TypeScript `compilerOptions.paths` alias entry.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TsPathAlias {
    /// Alias pattern prefix (e.g. `"@/*"`).
    pub prefix: String,
    /// Ordered replacement target paths (e.g. `["src/*"]`).
    pub targets: Vec<String>,
    /// Workspace-relative POSIX path to the declaring `tsconfig.json`.
    pub tsconfig_file: String,
}

/// Aggregated non-secret facts extracted from workspace configuration manifests.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigFacts {
    /// Discovered `pyproject.toml` files.
    pub pyproject_files: Vec<String>,
    /// Discovered `requirements*.txt` files.
    pub requirements_files: Vec<String>,
    /// Discovered `package.json` files.
    pub package_json_files: Vec<String>,
    /// Discovered `tsconfig.json` files.
    pub tsconfig_files: Vec<String>,
    /// Discovered `.env.example`/`.env.sample`/`.env.template` files.
    pub env_template_files: Vec<String>,
    /// Discovered `Dockerfile` and compose YAML files.
    pub docker_files: Vec<String>,
    /// All declared dependencies extracted from Python and JS/TS manifests.
    pub declared_deps: Vec<DeclaredDep>,
    /// Python console scripts from `[project.scripts]` and `[tool.poetry.scripts]`.
    pub py_entrypoints: Vec<String>,
    /// JS/TS entrypoints extracted from `main`, `module`, `bin`, and `exports`.
    pub js_entrypoints: Vec<String>,
    /// JS/TS npm script name -> command strings.
    pub js_scripts: BTreeMap<String, String>,
    /// First discovered `compilerOptions.baseUrl` value.
    pub ts_base_url: Option<String>,
    /// TypeScript `compilerOptions.paths` alias entries.
    pub ts_path_aliases: Vec<TsPathAlias>,
    /// Environment variable key names from `.env` templates (never values).
    pub env_template_keys: BTreeSet<String>,
    /// Environment variable key names from `Dockerfile` / compose files (never values).
    pub docker_env_keys: BTreeSet<String>,
    /// Exposed ports discovered in `Dockerfile` `EXPOSE` and compose `ports:`.
    pub exposed_ports: BTreeSet<String>,
    /// External infrastructure systems inferred from compose images and declared deps.
    pub external_systems: Vec<ExternalSystem>,
    /// Non-fatal parse or I/O warnings collected while scanning manifests.
    pub parse_warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigFileKind {
    PyProject,
    Requirements,
    PackageJson,
    TsConfig,
    EnvTemplate,
    Dockerfile,
    DockerCompose,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComposeSection {
    None,
    Ports(usize),
    Environment(usize),
}

impl ConfigFacts {
    /// Inspect a workspace file from disk when it is a supported non-secret config manifest.
    ///
    /// Forbidden secret-bearing files (`.env`, `.env.local`, `.pem`, `.key`, etc.) are silently
    /// skipped before any filesystem read occurs.
    pub fn parse_workspace_file(&mut self, root: &Path, path: &Path) {
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            return;
        };
        if is_forbidden_env_file(file_name) {
            return;
        }
        let lower = file_name.to_ascii_lowercase();
        if classify_config_file(&lower).is_none() {
            return;
        }
        // Reject symlinks and non-regular files before reading (prevents `.env.example -> .env`).
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return;
        }

        let rel = display_path(path.strip_prefix(root).unwrap_or(path));
        match fs::read_to_string(path) {
            Ok(content) => self.parse_file_content(&rel, &content),
            Err(source) => {
                let err = DiscoverError::Io { path: rel, source };
                self.parse_warnings.push(err.to_string());
            }
        }
    }

    /// Parse raw configuration manifest text purely in memory without performing disk I/O.
    ///
    /// Still enforces [`is_forbidden_env_file`] on the basename of `rel_path`.
    pub fn parse_file_content(&mut self, rel_path: &str, content: &str) {
        let rel = rel_path.replace('\\', "/");
        let file_name = rel.rsplit('/').next().unwrap_or(&rel);
        if is_forbidden_env_file(file_name) {
            return;
        }
        let lower = file_name.to_ascii_lowercase();
        let Some(kind) = classify_config_file(&lower) else {
            return;
        };

        let cleaned = strip_utf8_bom(content);
        match kind {
            ConfigFileKind::PyProject => self.parse_pyproject(&rel, cleaned),
            ConfigFileKind::Requirements => self.parse_requirements(&rel, &lower, cleaned),
            ConfigFileKind::PackageJson => self.parse_package_json(&rel, cleaned),
            ConfigFileKind::TsConfig => self.parse_tsconfig(&rel, cleaned),
            ConfigFileKind::EnvTemplate => self.parse_env_template(&rel, cleaned),
            ConfigFileKind::Dockerfile => self.parse_dockerfile(&rel, cleaned),
            ConfigFileKind::DockerCompose => self.parse_docker_compose(&rel, cleaned),
        }
    }

    /// Deterministically sort, deduplicate, and merge accumulated configuration facts.
    pub fn finalize(&mut self) {
        sort_dedup(&mut self.pyproject_files);
        sort_dedup(&mut self.requirements_files);
        sort_dedup(&mut self.package_json_files);
        sort_dedup(&mut self.tsconfig_files);
        sort_dedup(&mut self.env_template_files);
        sort_dedup(&mut self.docker_files);
        sort_dedup(&mut self.py_entrypoints);
        sort_dedup(&mut self.js_entrypoints);
        sort_dedup(&mut self.parse_warnings);

        self.declared_deps.sort_by(|a, b| {
            a.ecosystem
                .cmp(&b.ecosystem)
                .then_with(|| a.normalized.cmp(&b.normalized))
                .then_with(|| a.file.cmp(&b.file))
                .then_with(|| a.is_dev.cmp(&b.is_dev))
                .then_with(|| a.name.cmp(&b.name))
        });
        self.declared_deps.dedup();

        // Preserve target resolution precedence order inside each tsconfig alias.
        for alias in &mut self.ts_path_aliases {
            dedup_preserve_order(&mut alias.targets);
        }
        self.ts_path_aliases.sort_by(|a, b| {
            a.tsconfig_file
                .cmp(&b.tsconfig_file)
                .then_with(|| a.prefix.cmp(&b.prefix))
        });
        self.ts_path_aliases.dedup();

        let mut merged: BTreeMap<String, (String, String, BTreeSet<String>)> = BTreeMap::new();
        for sys in self.external_systems.drain(..) {
            let entry = merged
                .entry(sys.id)
                .or_insert_with(|| (sys.name, sys.category, BTreeSet::new()));
            for src in sys.detected_in {
                entry.2.insert(src);
            }
        }
        self.external_systems = merged
            .into_iter()
            .map(|(id, (name, category, sources))| ExternalSystem {
                id,
                name,
                category,
                detected_in: sources.into_iter().collect(),
            })
            .collect();
    }

    /// Compute configuration and dependency drift against analyzed source files.
    #[must_use]
    pub fn build_drift_summary(&self, files: &[FileAnalysis]) -> ConfigDriftSummary {
        let mut code_env_reads: BTreeSet<String> = BTreeSet::new();
        let mut py_imports: BTreeSet<String> = BTreeSet::new();
        let mut js_imports: BTreeSet<String> = BTreeSet::new();

        for file in files {
            for key in &file.env_reads {
                let trimmed = key.trim();
                if !trimmed.is_empty() {
                    code_env_reads.insert(trimmed.to_owned());
                }
            }
            for imp in &file.python_imports {
                if let Some(root) = imp.split('.').next() {
                    let norm = normalize_python_dep(root.trim());
                    if !norm.is_empty() {
                        py_imports.insert(norm);
                    }
                }
            }
            for imp in &file.js_imports {
                let spec = imp.specifier.trim();
                if spec.is_empty()
                    || spec.starts_with("./")
                    || spec.starts_with("../")
                    || spec.starts_with('/')
                    || spec.starts_with("node:")
                    || self.is_ts_alias_import(spec)
                {
                    continue;
                }
                if let Some(pkg) = normalize_js_import_package(spec) {
                    js_imports.insert(pkg);
                }
            }
        }

        let missing_in_env_example: Vec<String> = code_env_reads
            .iter()
            .filter(|key| {
                !self.env_template_keys.contains(*key)
                    && !IGNORED_OS_ENV_VARS.contains(&key.to_ascii_uppercase().as_str())
            })
            .cloned()
            .collect();

        let unused_in_env_example: Vec<String> = self
            .env_template_keys
            .iter()
            .filter(|key| {
                !code_env_reads.contains(*key)
                    && !COMMON_INFRA_ENV_HINTS.contains(&key.to_ascii_uppercase().as_str())
            })
            .cloned()
            .collect();

        let mut unused_deps: BTreeSet<String> = BTreeSet::new();
        for dep in &self.declared_deps {
            if dep.is_dev || is_ignored_runner_dep(&dep.normalized) {
                continue;
            }
            let used = match dep.ecosystem.as_str() {
                "python" => python_dep_is_imported(&dep.normalized, &py_imports),
                "js" => js_imports.contains(&dep.normalized),
                _ => true,
            };
            if !used {
                unused_deps.insert(dep.name.clone());
            }
        }

        ConfigDriftSummary {
            pyproject_files: unique_sorted(&self.pyproject_files),
            requirements_files: unique_sorted(&self.requirements_files),
            package_json_files: unique_sorted(&self.package_json_files),
            tsconfig_files: unique_sorted(&self.tsconfig_files),
            env_template_files: unique_sorted(&self.env_template_files),
            docker_files: unique_sorted(&self.docker_files),
            missing_in_env_example,
            unused_in_env_example,
            declared_unused_deps: unused_deps.into_iter().collect(),
            exposed_ports: self.exposed_ports.iter().cloned().collect(),
        }
    }

    fn parse_pyproject(&mut self, rel: &str, content: &str) {
        self.pyproject_files.push(rel.to_owned());
        let doc: TomlValue = match toml::from_str(content) {
            Ok(val) => val,
            Err(err) => {
                self.parse_warnings
                    .push(format!("{rel}: invalid TOML: {err}"));
                return;
            }
        };

        if let Some(project) = doc.get("project").and_then(TomlValue::as_table) {
            if let Some(deps) = project.get("dependencies").and_then(TomlValue::as_array) {
                for item in deps {
                    if let Some(spec) = item.as_str() {
                        self.add_python_requirement(rel, spec, false);
                    }
                }
            }
            if let Some(opt_groups) = project
                .get("optional-dependencies")
                .and_then(TomlValue::as_table)
            {
                for items in opt_groups.values() {
                    if let Some(arr) = items.as_array() {
                        for item in arr {
                            if let Some(spec) = item.as_str() {
                                self.add_python_requirement(rel, spec, true);
                            }
                        }
                    }
                }
            }
            if let Some(scripts) = project.get("scripts").and_then(TomlValue::as_table) {
                self.collect_py_scripts(scripts);
            }
        }

        if let Some(poetry) = doc
            .get("tool")
            .and_then(|t| t.get("poetry"))
            .and_then(TomlValue::as_table)
        {
            if let Some(deps) = poetry.get("dependencies").and_then(TomlValue::as_table) {
                self.collect_poetry_deps(rel, deps, false);
            }
            if let Some(dev_deps) = poetry.get("dev-dependencies").and_then(TomlValue::as_table) {
                self.collect_poetry_deps(rel, dev_deps, true);
            }
            if let Some(groups) = poetry.get("group").and_then(TomlValue::as_table) {
                for (group_name, group_val) in groups {
                    if let Some(deps) = group_val.get("dependencies").and_then(TomlValue::as_table)
                    {
                        let is_dev = !group_name.eq_ignore_ascii_case("main");
                        self.collect_poetry_deps(rel, deps, is_dev);
                    }
                }
            }
            if let Some(scripts) = poetry.get("scripts").and_then(TomlValue::as_table) {
                self.collect_py_scripts(scripts);
            }
        }
    }

    fn collect_poetry_deps(
        &mut self,
        rel: &str,
        deps: &toml::map::Map<String, TomlValue>,
        is_dev: bool,
    ) {
        for name in deps.keys() {
            if name.eq_ignore_ascii_case("python") {
                continue;
            }
            self.add_python_dep(rel, name, is_dev);
        }
    }

    fn collect_py_scripts(&mut self, scripts: &toml::map::Map<String, TomlValue>) {
        for (script_name, val) in scripts {
            let target = val
                .as_str()
                .or_else(|| val.get("callable").and_then(TomlValue::as_str));
            if let Some(callable) = target {
                self.py_entrypoints
                    .push(format!("{script_name} = {callable}"));
            } else {
                self.py_entrypoints.push(script_name.clone());
            }
        }
    }

    fn parse_requirements(&mut self, rel: &str, lower_name: &str, content: &str) {
        self.requirements_files.push(rel.to_owned());
        let is_dev = lower_name.contains("dev")
            || lower_name.contains("test")
            || lower_name.contains("lint");

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let without_comment = trimmed.split('#').next().unwrap_or("").trim();
            let without_cont = without_comment.trim_end_matches('\\').trim();
            if without_cont.is_empty()
                || without_cont.starts_with('-')
                || without_cont.contains("://")
            {
                continue;
            }
            self.add_python_requirement(rel, without_cont, is_dev);
        }
    }

    fn add_python_requirement(&mut self, rel: &str, spec: &str, is_dev: bool) {
        if let Some(name) = parse_python_requirement_name(spec) {
            self.add_python_dep(rel, &name, is_dev);
        }
    }

    fn add_python_dep(&mut self, rel: &str, raw_name: &str, is_dev: bool) {
        let name = raw_name.trim();
        let normalized = normalize_python_dep(name);
        if normalized.is_empty() {
            return;
        }
        if let Some((id, display, category)) = infer_external_system_from_dep("python", &normalized)
        {
            self.record_external_system(id, display, category, rel);
        }
        self.declared_deps.push(DeclaredDep {
            name: name.to_owned(),
            normalized,
            ecosystem: "python".to_owned(),
            file: rel.to_owned(),
            is_dev,
        });
    }

    fn parse_package_json(&mut self, rel: &str, content: &str) {
        self.package_json_files.push(rel.to_owned());
        let doc: JsonValue = match serde_json::from_str(content) {
            Ok(val) => val,
            Err(err) => {
                self.parse_warnings
                    .push(format!("{rel}: invalid JSON: {err}"));
                return;
            }
        };

        let Some(obj) = doc.as_object() else {
            self.parse_warnings
                .push(format!("{rel}: expected top-level JSON object"));
            return;
        };

        if let Some(deps) = obj.get("dependencies").and_then(JsonValue::as_object) {
            for name in deps.keys() {
                self.add_js_dep(rel, name, false);
            }
        }
        if let Some(dev_deps) = obj.get("devDependencies").and_then(JsonValue::as_object) {
            for name in dev_deps.keys() {
                self.add_js_dep(rel, name, true);
            }
        }
        if let Some(scripts) = obj.get("scripts").and_then(JsonValue::as_object) {
            for (name, cmd) in scripts {
                if let Some(cmd_str) = cmd.as_str() {
                    self.js_scripts
                        .entry(name.clone())
                        .or_insert_with(|| cmd_str.to_owned());
                }
            }
        }
        for key in ["main", "module"] {
            if let Some(entry) = obj.get(key).and_then(JsonValue::as_str) {
                let trimmed = entry.trim();
                if !trimmed.is_empty() {
                    self.js_entrypoints.push(trimmed.to_owned());
                }
            }
        }
        if let Some(bin) = obj.get("bin") {
            collect_json_strings(bin, &mut self.js_entrypoints);
        }
        if let Some(exports) = obj.get("exports") {
            collect_json_strings(exports, &mut self.js_entrypoints);
        }
    }

    fn add_js_dep(&mut self, rel: &str, raw_name: &str, is_dev: bool) {
        let name = raw_name.trim();
        let normalized = name.to_ascii_lowercase();
        if normalized.is_empty() {
            return;
        }
        if let Some((id, display, category)) = infer_external_system_from_dep("js", &normalized) {
            self.record_external_system(id, display, category, rel);
        }
        self.declared_deps.push(DeclaredDep {
            name: name.to_owned(),
            normalized,
            ecosystem: "js".to_owned(),
            file: rel.to_owned(),
            is_dev,
        });
    }

    fn parse_tsconfig(&mut self, rel: &str, content: &str) {
        self.tsconfig_files.push(rel.to_owned());
        let stripped = strip_jsonc(content);
        let doc: JsonValue = match serde_json::from_str(&stripped) {
            Ok(val) => val,
            Err(err) => {
                self.parse_warnings
                    .push(format!("{rel}: invalid JSON/JSONC: {err}"));
                return;
            }
        };

        let Some(opts) = doc.get("compilerOptions").and_then(JsonValue::as_object) else {
            return;
        };

        if let Some(base_url) = opts.get("baseUrl").and_then(JsonValue::as_str) {
            let trimmed = base_url.trim();
            if self.ts_base_url.is_none() && !trimmed.is_empty() {
                self.ts_base_url = Some(trimmed.to_owned());
            }
        }

        if let Some(paths) = opts.get("paths").and_then(JsonValue::as_object) {
            for (prefix, raw_targets) in paths {
                let mut targets = Vec::new();
                if let Some(arr) = raw_targets.as_array() {
                    for item in arr {
                        if let Some(target) = item.as_str() {
                            let trimmed = target.trim();
                            if !trimmed.is_empty() {
                                targets.push(trimmed.to_owned());
                            }
                        }
                    }
                }
                self.ts_path_aliases.push(TsPathAlias {
                    prefix: prefix.clone(),
                    targets,
                    tsconfig_file: rel.to_owned(),
                });
            }
        }
    }

    fn parse_env_template(&mut self, rel: &str, content: &str) {
        self.env_template_files.push(rel.to_owned());
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let body = strip_export_prefix(trimmed);
            // Discard the RHS value immediately so template values are never retained.
            let Some((raw_key, _discarded_value)) = body.split_once('=') else {
                continue;
            };
            let key = raw_key.trim();
            if is_valid_env_key(key) {
                self.env_template_keys.insert(key.to_owned());
            }
        }
    }

    fn parse_dockerfile(&mut self, rel: &str, content: &str) {
        self.docker_files.push(rel.to_owned());
        for instruction in join_dockerfile_continuations(content) {
            let trimmed = instruction.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (keyword, rest) = split_first_whitespace(trimmed);
            if keyword.eq_ignore_ascii_case("EXPOSE") {
                for port in extract_expose_ports(rest) {
                    self.exposed_ports.insert(port);
                }
            } else if keyword.eq_ignore_ascii_case("ENV") {
                extract_dockerfile_env_keys(rest, &mut self.docker_env_keys);
            }
        }
    }

    fn parse_docker_compose(&mut self, rel: &str, content: &str) {
        self.docker_files.push(rel.to_owned());
        let mut services_indent: Option<usize> = None;
        let mut service_indent: Option<usize> = None;
        let mut current_service: Option<String> = None;
        let mut section = ComposeSection::None;

        for raw_line in content.lines() {
            let no_comment = strip_yaml_comment(raw_line);
            let trimmed = no_comment.trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = yaml_indent(no_comment);

            if indent == 0 && !trimmed.starts_with('-') {
                service_indent = None;
                current_service = None;
                section = ComposeSection::None;
                if let Some((key, _)) = split_yaml_key_value(trimmed) {
                    services_indent = if key == "services" { Some(0) } else { None };
                } else {
                    services_indent = None;
                }
                continue;
            }

            let Some(svc_root) = services_indent else {
                continue;
            };
            if indent <= svc_root {
                continue;
            }

            // Exit the active `ports:` or `environment:` block on sibling keys, but keep list
            // items (`- ...`) that YAML allows at the same indentation as their parent key.
            match section {
                ComposeSection::Ports(sec_ind) | ComposeSection::Environment(sec_ind)
                    if indent <= sec_ind && !trimmed.starts_with('-') =>
                {
                    section = ComposeSection::None;
                }
                _ => {}
            }

            let is_seq_item =
                trimmed == "-" || trimmed.starts_with("- ") || trimmed.starts_with("-\t");

            if !is_seq_item {
                if service_indent.is_none() {
                    if let Some((svc_name, _)) = split_yaml_key_value(trimmed) {
                        service_indent = Some(indent);
                        current_service = Some(svc_name.to_owned());
                        section = ComposeSection::None;
                    }
                    continue;
                }
                if let Some(s_ind) = service_indent
                    && indent <= s_ind
                {
                    if let Some((svc_name, _)) = split_yaml_key_value(trimmed) {
                        current_service = Some(svc_name.to_owned());
                        section = ComposeSection::None;
                    }
                    continue;
                }
            }

            if current_service.is_none() {
                continue;
            }

            match section {
                ComposeSection::Ports(_) => {
                    self.record_compose_port_line(trimmed, is_seq_item);
                }
                ComposeSection::Environment(_) => {
                    self.record_compose_env_line(trimmed, is_seq_item);
                }
                ComposeSection::None => {
                    let Some((key, rest)) = split_yaml_key_value(trimmed) else {
                        continue;
                    };
                    let val = rest.trim();
                    match key {
                        "image" => {
                            let img = unquote_yaml_scalar(val);
                            if let Some((id, display, category)) =
                                infer_external_system_from_image(img)
                            {
                                self.record_external_system(id, display, category, rel);
                            }
                        }
                        "ports" => {
                            if let Some(inner) = strip_flow_delimiters(val, '[', ']') {
                                for item in split_flow_items(inner) {
                                    let port = unquote_yaml_scalar(item);
                                    if !port.is_empty() {
                                        self.exposed_ports.insert(port.to_owned());
                                    }
                                }
                            } else {
                                section = ComposeSection::Ports(indent);
                            }
                        }
                        "environment" => {
                            if let Some(inner) = strip_flow_delimiters(val, '{', '}') {
                                for item in split_flow_items(inner) {
                                    if let Some((raw_key, _discarded_value)) =
                                        split_yaml_key_value(item.trim())
                                    {
                                        let env_key = unquote_yaml_scalar(raw_key);
                                        if is_valid_env_key(env_key) {
                                            self.docker_env_keys.insert(env_key.to_owned());
                                        }
                                    }
                                }
                            } else if let Some(inner) = strip_flow_delimiters(val, '[', ']') {
                                for item in split_flow_items(inner) {
                                    record_env_assignment_key(
                                        unquote_yaml_scalar(item),
                                        &mut self.docker_env_keys,
                                    );
                                }
                            } else {
                                section = ComposeSection::Environment(indent);
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
    }

    fn record_compose_port_line(&mut self, trimmed: &str, is_seq_item: bool) {
        let body = if is_seq_item {
            trimmed.strip_prefix('-').unwrap_or(trimmed).trim()
        } else {
            trimmed
        };
        if body.is_empty() {
            return;
        }
        if let Some((key, rest)) = split_yaml_key_value(body) {
            if matches!(key, "published" | "target") {
                let port = unquote_yaml_scalar(rest);
                if !port.is_empty() {
                    self.exposed_ports.insert(port.to_owned());
                }
            }
            return;
        }
        let port = unquote_yaml_scalar(body);
        if !port.is_empty() {
            self.exposed_ports.insert(port.to_owned());
        }
    }

    fn record_compose_env_line(&mut self, trimmed: &str, is_seq_item: bool) {
        if is_seq_item {
            let item = trimmed.strip_prefix('-').unwrap_or(trimmed).trim();
            record_env_assignment_key(unquote_yaml_scalar(item), &mut self.docker_env_keys);
            return;
        }
        // Mapping syntax: `KEY: value` — discard the value immediately.
        if let Some((raw_key, _discarded_value)) = split_yaml_key_value(trimmed) {
            let key = unquote_yaml_scalar(raw_key);
            if is_valid_env_key(key) {
                self.docker_env_keys.insert(key.to_owned());
            }
        }
    }

    fn record_external_system(
        &mut self,
        id: &'static str,
        name: &'static str,
        category: &'static str,
        detected_in: &str,
    ) {
        self.external_systems.push(ExternalSystem {
            id: id.to_owned(),
            name: name.to_owned(),
            category: category.to_owned(),
            detected_in: vec![detected_in.to_owned()],
        });
    }

    fn is_ts_alias_import(&self, specifier: &str) -> bool {
        self.ts_path_aliases.iter().any(|alias| {
            if let Some(prefix) = alias.prefix.strip_suffix('*') {
                specifier.starts_with(prefix)
            } else {
                specifier == alias.prefix
            }
        })
    }
}

fn classify_config_file(lower_name: &str) -> Option<ConfigFileKind> {
    match lower_name {
        "pyproject.toml" => Some(ConfigFileKind::PyProject),
        "package.json" => Some(ConfigFileKind::PackageJson),
        "tsconfig.json" => Some(ConfigFileKind::TsConfig),
        ".env.example" | ".env.sample" | ".env.template" => Some(ConfigFileKind::EnvTemplate),
        "dockerfile" => Some(ConfigFileKind::Dockerfile),
        "docker-compose.yml" | "docker-compose.yaml" | "compose.yml" | "compose.yaml" => {
            Some(ConfigFileKind::DockerCompose)
        }
        _ if lower_name.starts_with("requirements") && lower_name.ends_with(".txt") => {
            Some(ConfigFileKind::Requirements)
        }
        _ => None,
    }
}

fn parse_python_requirement_name(spec: &str) -> Option<String> {
    let without_marker = spec.split(';').next()?.trim();
    let without_url = without_marker.split('@').next()?.trim();
    let without_extras = without_url.split('[').next()?.trim();
    let end = without_extras
        .find(['=', '<', '>', '!', '~', ' ', '\t'])
        .unwrap_or(without_extras.len());
    let name = without_extras[..end].trim();
    let first = name.chars().next()?;
    if !first.is_ascii_alphanumeric() {
        return None;
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return None;
    }
    Some(name.to_owned())
}

fn normalize_python_dep(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_sep = false;
    for ch in name.chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !last_sep && !out.is_empty() {
                out.push('_');
                last_sep = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            last_sep = false;
        }
    }
    if out.ends_with('_') {
        out.pop();
    }
    out
}

fn normalize_js_import_package(specifier: &str) -> Option<String> {
    let lower = specifier.to_ascii_lowercase();
    if lower.starts_with('@') {
        let mut parts = lower.split('/');
        let scope = parts.next()?;
        let pkg = parts.next()?;
        if scope.len() <= 1 || pkg.is_empty() {
            return None;
        }
        Some(format!("{scope}/{pkg}"))
    } else {
        let pkg = lower.split('/').next()?;
        if pkg.is_empty() {
            None
        } else {
            Some(pkg.to_owned())
        }
    }
}

fn is_ignored_runner_dep(normalized: &str) -> bool {
    normalized.starts_with("@types/") || IGNORED_RUNNER_DEPS.contains(&normalized)
}

fn python_dep_is_imported(normalized: &str, py_imports: &BTreeSet<String>) -> bool {
    if py_imports.contains(normalized) {
        return true;
    }
    for (dep_key, alias) in PYTHON_IMPORT_ALIASES {
        if *dep_key == normalized && py_imports.contains(*alias) {
            return true;
        }
    }
    false
}

fn collect_json_strings(value: &JsonValue, out: &mut Vec<String>) {
    match value {
        JsonValue::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_owned());
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                collect_json_strings(item, out);
            }
        }
        JsonValue::Object(map) => {
            for val in map.values() {
                collect_json_strings(val, out);
            }
        }
        JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {}
    }
}

/// Strip `//` and `/* */` comments and trailing commas from JSONC while keeping string literals
/// (including `http://` URLs and glob patterns like `@/*`) intact.
fn strip_jsonc(input: &str) -> String {
    let mut no_comments = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_string = false;
    let mut escaped = false;

    while let Some(ch) = chars.next() {
        if in_string {
            no_comments.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }

        if ch == '"' {
            in_string = true;
            no_comments.push(ch);
            continue;
        }

        if ch == '/' {
            match chars.peek() {
                Some('/') => {
                    let _ = chars.next();
                    for next in chars.by_ref() {
                        if next == '\n' {
                            no_comments.push('\n');
                            break;
                        }
                    }
                    continue;
                }
                Some('*') => {
                    let _ = chars.next();
                    let mut prev = '\0';
                    for next in chars.by_ref() {
                        if next == '\n' {
                            no_comments.push('\n');
                        }
                        if prev == '*' && next == '/' {
                            break;
                        }
                        prev = next;
                    }
                    continue;
                }
                _ => {}
            }
        }

        no_comments.push(ch);
    }

    let mut out = String::with_capacity(no_comments.len());
    in_string = false;
    escaped = false;
    for (idx, ch) in no_comments.char_indices() {
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }

        if ch == '"' {
            in_string = true;
            out.push(ch);
            continue;
        }

        if ch == ',' {
            let next_non_ws = no_comments[idx + 1..]
                .chars()
                .find(|c| !c.is_ascii_whitespace());
            if matches!(next_non_ws, Some('}' | ']')) {
                continue;
            }
        }

        out.push(ch);
    }

    out
}

fn strip_export_prefix(line: &str) -> &str {
    if let Some(rest) = line.strip_prefix("export")
        && rest.starts_with([' ', '\t'])
    {
        rest.trim_start()
    } else {
        line
    }
}

fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn record_env_assignment_key(entry: &str, out: &mut BTreeSet<String>) {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return;
    }
    let raw_key = match trimmed.split_once('=') {
        Some((k, _discarded_value)) => k.trim(),
        None => trimmed,
    };
    if is_valid_env_key(raw_key) {
        out.insert(raw_key.to_owned());
    }
}

fn join_dockerfile_continuations(content: &str) -> Vec<String> {
    let mut instructions = Vec::new();
    let mut buf = String::new();
    let mut continuing = false;

    for raw_line in content.lines() {
        let trimmed_end = raw_line.trim_end();
        let trimmed = trimmed_end.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        if let Some(without_slash) = trimmed_end.strip_suffix('\\') {
            if !buf.is_empty() {
                buf.push(' ');
            }
            buf.push_str(without_slash.trim());
            continuing = true;
            continue;
        }

        if continuing {
            if !buf.is_empty() {
                buf.push(' ');
            }
            buf.push_str(trimmed);
            instructions.push(std::mem::take(&mut buf));
            continuing = false;
        } else {
            instructions.push(trimmed.to_owned());
        }
    }

    if !buf.is_empty() {
        instructions.push(buf);
    }
    instructions
}

fn split_first_whitespace(s: &str) -> (&str, &str) {
    match s.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => (&s[..idx], s[idx..].trim_start()),
        None => (s, ""),
    }
}

fn extract_expose_ports(rest: &str) -> Vec<String> {
    let mut ports = Vec::new();
    for token in rest.split_ascii_whitespace() {
        if token.starts_with('-') || token.starts_with('$') {
            continue;
        }
        if token.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            ports.push(token.to_owned());
        }
    }
    ports
}

/// Extract environment variable key names from a Dockerfile `ENV` argument list while discarding
/// all values in both legacy (`ENV KEY value`) and modern (`ENV K1=V1 K2="V 2"`) forms.
fn extract_dockerfile_env_keys(rest: &str, out: &mut BTreeSet<String>) {
    let trimmed = rest.trim_start();
    if trimmed.is_empty() {
        return;
    }
    let (first_tok, _) = split_first_whitespace(trimmed);
    if !first_tok.contains('=') {
        if is_valid_env_key(first_tok) {
            out.insert(first_tok.to_owned());
        }
        return;
    }

    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let key_start = i;
        while i < bytes.len() && bytes[i] != b'=' && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() || bytes[i] != b'=' {
            continue;
        }
        let key = &trimmed[key_start..i];
        if is_valid_env_key(key) {
            out.insert(key.to_owned());
        }
        // Skip `=` and advance past the value token respecting quotes and backslash escapes.
        i += 1;
        if i >= bytes.len() {
            break;
        }
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            b'\'' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }
            _ => {
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                        continue;
                    }
                    i += 1;
                }
            }
        }
    }
}

fn yaml_indent(line: &str) -> usize {
    let mut indent = 0;
    for ch in line.chars() {
        match ch {
            ' ' => indent += 1,
            '\t' => indent += 2,
            _ => break,
        }
    }
    indent
}

fn strip_yaml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev_ws = true;

    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_double = true;
                prev_ws = false;
            }
            '\'' => {
                in_single = true;
                prev_ws = false;
            }
            '#' if prev_ws => return &line[..idx],
            ' ' | '\t' => prev_ws = true,
            _ => prev_ws = false,
        }
    }
    line
}

fn split_yaml_key_value(trimmed: &str) -> Option<(&str, &str)> {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (idx, ch) in trimmed.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            ':' => {
                let rest = &trimmed[idx + 1..];
                if rest.is_empty() || rest.starts_with([' ', '\t']) {
                    return Some((trimmed[..idx].trim(), rest));
                }
            }
            _ => {}
        }
    }
    None
}

fn unquote_yaml_scalar(value: &str) -> &str {
    let trimmed = value.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner;
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return inner;
    }
    trimmed
}

fn strip_flow_delimiters(value: &str, open: char, close: char) -> Option<&str> {
    value
        .trim()
        .strip_prefix(open)
        .and_then(|s| s.strip_suffix(close))
}

fn split_flow_items(inner: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut start = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;

    for (idx, ch) in inner.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            ',' => {
                let item = inner[start..idx].trim();
                if !item.is_empty() {
                    items.push(item);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }

    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(tail);
    }
    items
}

fn infer_external_system_from_image(
    image: &str,
) -> Option<(&'static str, &'static str, &'static str)> {
    let lower = image.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let without_digest = lower.split('@').next().unwrap_or(&lower);
    let repo_last = without_digest.rsplit('/').next().unwrap_or(without_digest);
    let name_part = repo_last.split(':').next().unwrap_or(repo_last);

    for token in name_part.split(['-', '_', '.']) {
        let hit = match token {
            "postgres" | "postgresql" | "postgis" | "timescaledb" => {
                Some(("ext:postgres", "PostgreSQL", "database"))
            }
            "redis" | "valkey" => Some(("ext:redis", "Redis", "cache")),
            "mongo" | "mongodb" => Some(("ext:mongodb", "MongoDB", "database")),
            "mysql" => Some(("ext:mysql", "MySQL", "database")),
            "mariadb" => Some(("ext:mariadb", "MariaDB", "database")),
            "sqlite" => Some(("ext:sqlite", "SQLite", "database")),
            "rabbitmq" => Some(("ext:rabbitmq", "RabbitMQ", "queue")),
            "kafka" => Some(("ext:kafka", "Kafka", "queue")),
            "minio" => Some(("ext:s3", "Object Storage (S3)", "storage")),
            "nginx" => Some(("ext:nginx", "Nginx", "proxy")),
            "elasticsearch" | "opensearch" => {
                Some(("ext:elasticsearch", "Elasticsearch", "database"))
            }
            "mailhog" => Some(("ext:mailhog", "MailHog", "http_api")),
            "mailpit" => Some(("ext:mailpit", "Mailpit", "http_api")),
            "memcached" => Some(("ext:memcached", "Memcached", "cache")),
            "clickhouse" => Some(("ext:clickhouse", "ClickHouse", "database")),
            "localstack" => Some(("ext:s3", "Object Storage (S3)", "storage")),
            "caddy" => Some(("ext:caddy", "Caddy", "proxy")),
            "traefik" => Some(("ext:traefik", "Traefik", "proxy")),
            _ => None,
        };
        if hit.is_some() {
            return hit;
        }
    }
    None
}

fn infer_external_system_from_dep(
    ecosystem: &str,
    normalized: &str,
) -> Option<(&'static str, &'static str, &'static str)> {
    match ecosystem {
        "python" => match normalized {
            "postgres" | "psycopg" | "psycopg2" | "psycopg2_binary" | "psycopg_binary"
            | "asyncpg" | "sqlalchemy" => Some(("ext:postgres", "PostgreSQL", "database")),
            "redis" => Some(("ext:redis", "Redis", "cache")),
            "pymongo" | "motor" => Some(("ext:mongodb", "MongoDB", "database")),
            "pymysql" | "mysqlclient" => Some(("ext:mysql", "MySQL", "database")),
            "aiosqlite" | "pysqlite3" | "sqlite3" => Some(("ext:sqlite", "SQLite", "database")),
            "boto3" | "botocore" | "minio" | "s3fs" => {
                Some(("ext:s3", "Object Storage (S3)", "storage"))
            }
            "kafka" | "aiokafka" | "confluent_kafka" | "kafka_python" => {
                Some(("ext:kafka", "Kafka", "queue"))
            }
            "pika" | "aio_pika" | "rabbitmq" => Some(("ext:rabbitmq", "RabbitMQ", "queue")),
            "celery" => Some(("ext:celery", "Celery", "queue")),
            "elasticsearch" | "opensearch_py" => {
                Some(("ext:elasticsearch", "Elasticsearch", "database"))
            }
            "httpx" | "requests" | "aiohttp" | "reqwest" => {
                Some(("ext:http_api", "External HTTP API", "http_api"))
            }
            _ => None,
        },
        "js" => match normalized {
            "pg" | "postgres" | "prisma" | "@prisma/client" => {
                Some(("ext:postgres", "PostgreSQL", "database"))
            }
            "redis" | "ioredis" => Some(("ext:redis", "Redis", "cache")),
            "mongoose" | "mongodb" => Some(("ext:mongodb", "MongoDB", "database")),
            "mysql" | "mysql2" => Some(("ext:mysql", "MySQL", "database")),
            "sqlite" | "sqlite3" | "better-sqlite3" => Some(("ext:sqlite", "SQLite", "database")),
            "minio" | "@aws-sdk/client-s3" | "s3" => {
                Some(("ext:s3", "Object Storage (S3)", "storage"))
            }
            "kafkajs" => Some(("ext:kafka", "Kafka", "queue")),
            "amqplib" => Some(("ext:rabbitmq", "RabbitMQ", "queue")),
            "axios" | "got" | "undici" => Some(("ext:http_api", "External HTTP API", "http_api")),
            _ => None,
        },
        _ => None,
    }
}

fn sort_dedup(values: &mut Vec<String>) {
    values.sort();
    values.dedup();
}

fn unique_sorted(values: &[String]) -> Vec<String> {
    let mut copy = values.to_vec();
    sort_dedup(&mut copy);
    copy
}

fn dedup_preserve_order(values: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    values.retain(|item| seen.insert(item.clone()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph_ir::JsImport;

    #[test]
    fn parses_pep621_and_poetry_pyproject_toml() {
        let mut facts = ConfigFacts::default();
        let pep621 = r#"
[project]
name = "demo-api"
dependencies = [
    "fastapi[standard]>=0.110.0; python_version >= '3.10'",
    "SQLAlchemy>=2.0",
    "PyYAML~=6.0",
]

[project.optional-dependencies]
dev = ["pytest>=8.0"]

[project.scripts]
demo-cli = "demo.cli:main"
"#;
        let poetry = r#"
[tool.poetry.dependencies]
python = "^3.12"
redis = "^5.0"
requests = "^2.31"

[tool.poetry.group.dev.dependencies]
ruff = "^0.5"

[tool.poetry.scripts]
worker = { callable = "demo.worker:run" }
"#;
        facts.parse_file_content("pyproject.toml", pep621);
        facts.parse_file_content("services/worker/pyproject.toml", poetry);
        facts.finalize();

        assert_eq!(
            facts.pyproject_files,
            vec!["pyproject.toml", "services/worker/pyproject.toml"]
        );
        assert!(
            facts
                .declared_deps
                .iter()
                .any(|d| d.normalized == "fastapi" && !d.is_dev && d.ecosystem == "python")
        );
        assert!(
            facts
                .declared_deps
                .iter()
                .any(|d| d.normalized == "sqlalchemy" && !d.is_dev)
        );
        assert!(
            facts
                .declared_deps
                .iter()
                .any(|d| d.normalized == "pytest" && d.is_dev)
        );
        assert!(
            facts
                .declared_deps
                .iter()
                .any(|d| d.normalized == "ruff" && d.is_dev)
        );
        assert!(facts.declared_deps.iter().all(|d| d.normalized != "python"));
        assert_eq!(
            facts.py_entrypoints,
            vec!["demo-cli = demo.cli:main", "worker = demo.worker:run"]
        );
        let sys_ids: BTreeSet<&str> = facts
            .external_systems
            .iter()
            .map(|s| s.id.as_str())
            .collect();
        assert!(sys_ids.contains("ext:postgres"));
        assert!(sys_ids.contains("ext:redis"));
        assert!(sys_ids.contains("ext:http_api"));
    }

    #[test]
    fn parses_requirements_txt_and_dev_variants() {
        let mut facts = ConfigFacts::default();
        let reqs = r#"
# core dependencies
-r base.txt
--index-url https://pypi.org/simple
psycopg2-binary[pool]==2.9.9; sys_platform != "win32" # db driver
beautifulsoup4>=4.12,<5.0
git+https://example.com/org/repo.git#egg=ignored
python-dotenv == 1.0.1 \
    --hash=sha256:deadbeef
"#;
        facts.parse_file_content("requirements.txt", reqs);
        facts.parse_file_content("requirements-dev.txt", "pytest>=8.0\nblack==24.4\n");
        facts.finalize();

        let runtime: Vec<&str> = facts
            .declared_deps
            .iter()
            .filter(|d| !d.is_dev)
            .map(|d| d.normalized.as_str())
            .collect();
        assert_eq!(
            runtime,
            vec!["beautifulsoup4", "psycopg2_binary", "python_dotenv"]
        );
        assert!(
            facts
                .declared_deps
                .iter()
                .any(|d| d.normalized == "pytest" && d.is_dev)
        );
        assert!(
            facts
                .external_systems
                .iter()
                .any(|s| s.id == "ext:postgres")
        );
    }

    #[test]
    fn parses_package_json_entrypoints_scripts_and_deps() {
        let mut facts = ConfigFacts::default();
        let pkg = r#"{
            "name": "web-ui",
            "main": "dist/index.js",
            "module": "dist/index.mjs",
            "bin": { "webui": "bin/cli.js" },
            "exports": {
                ".": {
                    "import": "./dist/index.mjs",
                    "require": "./dist/index.js"
                }
            },
            "scripts": {
                "dev": "vite",
                "build": "tsc && vite build"
            },
            "dependencies": {
                "axios": "^1.7.0",
                "react": "^19.0.0",
                "lodash-es": "^4.17.21"
            },
            "devDependencies": {
                "@types/react": "^19.0.0",
                "typescript": "^5.7.0"
            }
        }"#;
        facts.parse_file_content("web/package.json", pkg);
        facts.finalize();

        assert_eq!(facts.package_json_files, vec!["web/package.json"]);
        assert_eq!(
            facts.js_entrypoints,
            vec![
                "./dist/index.js",
                "./dist/index.mjs",
                "bin/cli.js",
                "dist/index.js",
                "dist/index.mjs"
            ]
        );
        assert_eq!(
            facts.js_scripts.get("build").map(String::as_str),
            Some("tsc && vite build")
        );
        assert!(
            facts
                .declared_deps
                .iter()
                .any(|d| d.normalized == "axios" && d.ecosystem == "js" && !d.is_dev)
        );
        assert!(
            facts
                .declared_deps
                .iter()
                .any(|d| d.normalized == "@types/react" && d.is_dev)
        );
        assert!(
            facts
                .external_systems
                .iter()
                .any(|s| s.id == "ext:http_api")
        );
    }

    #[test]
    fn parses_jsonc_tsconfig_preserving_urls_and_globs() {
        let mut facts = ConfigFacts::default();
        let tsconfig = r#"{
            // Top-level comment
            "compilerOptions": {
                /* Multi-line
                   comment with http://ignored.local */
                "baseUrl": "./src", // trailing inline comment
                "schemaHint": "http://example.com/schema/*not-comment*/",
                "paths": {
                    "@/*": ["*",],
                    "@api/*": ["api/*", "shared/api/*",],
                },
            },
        }"#;
        facts.parse_file_content("web/tsconfig.json", tsconfig);
        facts.finalize();

        assert!(
            facts.parse_warnings.is_empty(),
            "{:?}",
            facts.parse_warnings
        );
        assert_eq!(facts.tsconfig_files, vec!["web/tsconfig.json"]);
        assert_eq!(facts.ts_base_url.as_deref(), Some("./src"));
        assert_eq!(
            facts.ts_path_aliases,
            vec![
                TsPathAlias {
                    prefix: "@/*".to_owned(),
                    targets: vec!["*".to_owned()],
                    tsconfig_file: "web/tsconfig.json".to_owned(),
                },
                TsPathAlias {
                    prefix: "@api/*".to_owned(),
                    targets: vec!["api/*".to_owned(), "shared/api/*".to_owned()],
                    tsconfig_file: "web/tsconfig.json".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn strips_env_values_and_refuses_real_env_files() {
        let mut facts = ConfigFacts::default();
        let template = "\u{FEFF}# Database config\nexport API_TOKEN=NEVER_STORE_THIS_VALUE\nDB_URL=postgres://u:s3cr3t@host/db\n# COMMENTED=1\n";
        facts.parse_file_content(".env.example", template);
        facts.parse_file_content(".env", "LEAKED_REAL=top_secret\n");
        facts.parse_file_content(".env.local", "LEAKED_LOCAL=top_secret\n");
        facts.parse_file_content(".env.production", "LEAKED_PROD=top_secret\n");
        facts.parse_file_content("certs/server.key", "PRIVATE_KEY=nope\n");
        facts.finalize();

        assert_eq!(facts.env_template_files, vec![".env.example"]);
        assert_eq!(
            facts.env_template_keys,
            BTreeSet::from(["API_TOKEN".to_owned(), "DB_URL".to_owned()])
        );
        let serialized = serde_json::to_string(&facts).expect("serialize ConfigFacts");
        assert!(!serialized.contains("NEVER_STORE_THIS_VALUE"));
        assert!(!serialized.contains("s3cr3t"));
        assert!(!serialized.contains("LEAKED_"));

        let tmp = tempfile::tempdir().expect("tempdir");
        fs::write(tmp.path().join(".env"), "DISK_SECRET=must_not_be_read\n").expect("write .env");
        fs::write(
            tmp.path().join(".env.template"),
            "PUBLIC_KEY_NAME=placeholder_ignored\n",
        )
        .expect("write template");
        facts.parse_workspace_file(tmp.path(), &tmp.path().join(".env"));
        facts.parse_workspace_file(tmp.path(), &tmp.path().join(".env.template"));
        facts.finalize();

        assert!(facts.env_template_keys.contains("PUBLIC_KEY_NAME"));
        assert!(!facts.env_template_keys.contains("DISK_SECRET"));
        let serialized_after = serde_json::to_string(&facts).expect("serialize ConfigFacts");
        assert!(!serialized_after.contains("placeholder_ignored"));
        assert!(!serialized_after.contains("must_not_be_read"));
    }

    #[test]
    fn parses_dockerfile_and_docker_compose_without_retaining_values() {
        let mut facts = ConfigFacts::default();
        let dockerfile = r#"
FROM python:3.12-slim
ENV APP_MODE="prod mode" \
    WORKERS=4 \
    TOKEN='secret=tok'
ENV LEGACY_DSN postgres://user:pass@db/main?sslmode=require
EXPOSE 8000/tcp 9090
"#;
        let compose = r#"
services:
  api:
    build: .
    ports:
      - "8080:8080"
      - target: 8443
        published: "8443"
    environment:
      - API_SECRET=compose_secret_val
      - PASSTHROUGH_VAR # forwarded from shell
      - "QUOTED_ENV=hidden_val"
  db:
    image: postgres:16-alpine
    environment:
      POSTGRES_USER: app
      POSTGRES_PASSWORD: db_password_val
    ports: ["5432:5432"]
  cache:
    image: bitnami/redis:7.2
  broker:
    image: confluentinc/cp-kafka:7.6.0
    environment: { KAFKA_BROKER_ID: "1", BROKER_SECRET: "no_leak" }
  proxy:
    image: nginx:1.25-alpine
volumes:
  pgdata:
"#;
        facts.parse_file_content("Dockerfile", dockerfile);
        facts.parse_file_content("docker-compose.yml", compose);
        facts.finalize();

        assert_eq!(facts.docker_files, vec!["Dockerfile", "docker-compose.yml"]);
        for expected in [
            "APP_MODE",
            "WORKERS",
            "TOKEN",
            "LEGACY_DSN",
            "API_SECRET",
            "PASSTHROUGH_VAR",
            "QUOTED_ENV",
            "POSTGRES_USER",
            "POSTGRES_PASSWORD",
            "KAFKA_BROKER_ID",
            "BROKER_SECRET",
        ] {
            assert!(
                facts.docker_env_keys.contains(expected),
                "missing env key {expected}: {:?}",
                facts.docker_env_keys
            );
        }
        assert!(!facts.docker_env_keys.contains("sslmode"));

        for port in ["8000/tcp", "9090", "8080:8080", "8443", "5432:5432"] {
            assert!(
                facts.exposed_ports.contains(port),
                "missing port {port}: {:?}",
                facts.exposed_ports
            );
        }

        let sys_ids: BTreeSet<&str> = facts
            .external_systems
            .iter()
            .map(|s| s.id.as_str())
            .collect();
        assert!(sys_ids.contains("ext:postgres"));
        assert!(sys_ids.contains("ext:redis"));
        assert!(sys_ids.contains("ext:kafka"));
        assert!(sys_ids.contains("ext:nginx"));

        let serialized = serde_json::to_string(&facts).expect("serialize ConfigFacts");
        for secret in [
            "prod mode",
            "secret=tok",
            "pass@db",
            "compose_secret_val",
            "hidden_val",
            "db_password_val",
            "no_leak",
        ] {
            assert!(!serialized.contains(secret), "leaked value: {secret}");
        }
    }

    #[test]
    fn builds_drift_summary_for_env_and_unused_deps() {
        let mut facts = ConfigFacts::default();
        facts.parse_file_content(
            ".env.example",
            "USED_KEY=1\nOLD_UNUSED_KEY=2\nLOG_LEVEL=info\n",
        );
        facts.parse_file_content(
            "requirements.txt",
            "PyYAML==6.0\nPillow==10.3\npython-dotenv==1.0\nunused-py-lib==0.1\npytest==8.2\n",
        );
        facts.parse_file_content(
            "package.json",
            r#"{
                "dependencies": {
                    "react": "^19.0.0",
                    "unused-js-lib": "^1.0.0",
                    "vite": "^6.0.0"
                },
                "devDependencies": {
                    "vitest": "^2.0.0",
                    "@types/node": "^22.0.0"
                }
            }"#,
        );
        facts.parse_file_content(
            "tsconfig.json",
            r#"{ "compilerOptions": { "paths": { "@/*": ["src/*"] } } }"#,
        );
        facts.finalize();

        let files = vec![
            FileAnalysis {
                rel_path: "app.py".to_owned(),
                language: "python".to_owned(),
                env_reads: vec![
                    "USED_KEY".to_owned(),
                    "MISSING_API_KEY".to_owned(),
                    "PATH".to_owned(),
                    "HOME".to_owned(),
                    "NODE_ENV".to_owned(),
                ],
                python_imports: vec![
                    "yaml.safe_load".to_owned(),
                    "PIL.Image".to_owned(),
                    "dotenv".to_owned(),
                ],
                ..FileAnalysis::default()
            },
            FileAnalysis {
                rel_path: "src/App.tsx".to_owned(),
                language: "typescript".to_owned(),
                js_imports: vec![
                    JsImport {
                        specifier: "react".to_owned(),
                        names: vec!["useState".to_owned()],
                        is_reexport: false,
                        is_dynamic: false,
                        line: 1,
                    },
                    JsImport {
                        specifier: "@/lib/client".to_owned(),
                        names: vec!["api".to_owned()],
                        is_reexport: false,
                        is_dynamic: false,
                        line: 2,
                    },
                ],
                ..FileAnalysis::default()
            },
        ];

        let drift = facts.build_drift_summary(&files);
        assert_eq!(drift.missing_in_env_example, vec!["MISSING_API_KEY"]);
        assert_eq!(drift.unused_in_env_example, vec!["OLD_UNUSED_KEY"]);
        assert_eq!(
            drift.declared_unused_deps,
            vec!["unused-js-lib", "unused-py-lib"]
        );
    }
}
