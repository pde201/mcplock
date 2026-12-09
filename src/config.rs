use anyhow::{Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LockMode {
    /// Trust On First Use: create/update lock entry on first observation, block any later drift.
    Tofu,
    /// Require an existing lockfile entry; fail closed if missing or modified.
    Strict,
    /// Log drift warnings without blocking.
    Warn,
}

impl Default for LockMode {
    fn default() -> Self {
        Self::Tofu
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub version: u32,
    pub lock_mode: LockMode,
    pub lockfile: PathBuf,
    pub audit_db: PathBuf,
    pub budgets: BudgetConfig,
    pub tools: ToolFilterConfig,
    pub taint: TaintConfig,
    pub scanners: ScannerConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct BudgetConfig {
    pub max_calls_per_session: u64,
    pub max_consecutive_same_tool: u64,
    pub max_response_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ToolFilterConfig {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct TaintConfig {
    pub enabled: bool,
    pub block_sinks_when_tainted: bool,
    pub untrusted_sources: Vec<String>,
    pub sensitive_sinks: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScannerConfig {
    pub scan_tool_descriptions: bool,
    pub scan_tool_responses: bool,
    pub block_prompt_injection: bool,
    pub block_secret_exfiltration: bool,
    pub redact_secrets_in_responses: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            version: 1,
            lock_mode: LockMode::Tofu,
            lockfile: PathBuf::from("mcp-lock.json"),
            audit_db: PathBuf::from("mcplock-audit.sqlite"),
            budgets: BudgetConfig::default(),
            tools: ToolFilterConfig::default(),
            taint: TaintConfig::default(),
            scanners: ScannerConfig::default(),
        }
    }
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            max_calls_per_session: 100,
            max_consecutive_same_tool: 8,
            max_response_bytes: 512 * 1024,
        }
    }
}

impl Default for ToolFilterConfig {
    fn default() -> Self {
        Self {
            allow: vec!["*".to_string()],
            deny: vec!["delete_database".to_string(), "drop_table".to_string()],
        }
    }
}

impl Default for TaintConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            block_sinks_when_tainted: true,
            untrusted_sources: vec![
                "fetch_*".into(),
                "web_*".into(),
                "http_get*".into(),
                "browse_*".into(),
                "read_email*".into(),
                "search_web*".into(),
                "jira_*".into(),
                "slack_read*".into(),
                "rag_*".into(),
            ],
            sensitive_sinks: vec![
                "bash".into(),
                "exec*".into(),
                "shell*".into(),
                "run_command".into(),
                "send_email*".into(),
                "http_post*".into(),
                "http_put*".into(),
                "write_file".into(),
                "delete_*".into(),
                "db_write*".into(),
            ],
        }
    }
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self {
            scan_tool_descriptions: true,
            scan_tool_responses: true,
            block_prompt_injection: true,
            block_secret_exfiltration: true,
            redact_secrets_in_responses: true,
        }
    }
}

impl PolicyConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read policy file {}", path.display()))?;
        let cfg: PolicyConfig = serde_yaml::from_str(&raw)
            .with_context(|| format!("invalid YAML in policy file {}", path.display()))?;
        Ok(cfg)
    }

    pub fn compile_matchers(&self) -> Result<CompiledMatchers> {
        Ok(CompiledMatchers {
            allow: build_globset(&self.tools.allow)?,
            deny: build_globset(&self.tools.deny)?,
            untrusted_sources: build_globset(&self.taint.untrusted_sources)?,
            sensitive_sinks: build_globset(&self.taint.sensitive_sinks)?,
        })
    }
}

pub struct CompiledMatchers {
    pub allow: GlobSet,
    pub deny: GlobSet,
    pub untrusted_sources: GlobSet,
    pub sensitive_sinks: GlobSet,
}

impl CompiledMatchers {
    pub fn is_tool_allowed(&self, tool_name: &str) -> bool {
        if self.deny.is_match(tool_name) {
            return false;
        }
        self.allow.is_match(tool_name)
    }

    pub fn is_untrusted_source(&self, tool_name: &str) -> bool {
        self.untrusted_sources.is_match(tool_name)
    }

    pub fn is_sensitive_sink(&self, tool_name: &str) -> bool {
        self.sensitive_sinks.is_match(tool_name)
    }
}

fn build_globset(patterns: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pat in patterns {
        builder.add(Glob::new(pat).with_context(|| format!("invalid glob pattern '{pat}'"))?);
    }
    Ok(builder.build()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_matchers_classify_sources_sinks_and_denies() {
        let cfg = PolicyConfig::default();
        let m = cfg.compile_matchers().unwrap();
        assert!(m.is_tool_allowed("read_file"));
        assert!(!m.is_tool_allowed("delete_database"));
        assert!(m.is_untrusted_source("fetch_url"));
        assert!(m.is_untrusted_source("read_email_thread"));
        assert!(!m.is_untrusted_source("read_file"));
        assert!(m.is_sensitive_sink("send_email"));
        assert!(m.is_sensitive_sink("bash"));
        assert!(!m.is_sensitive_sink("fetch_url"));
    }
}
