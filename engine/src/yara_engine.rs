use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

const YARA_SCAN_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YaraRule {
    pub name: String,
    pub description: String,
    pub severity: String,
    pub patterns: Vec<Vec<u8>>,
    pub min_matches: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraMatch {
    pub rule_name: String,
    pub description: String,
    pub severity: String,
    pub matched_count: usize,
}

/// Встроенный базовый набор правил исиSec на синтаксисе YARA-X (лицензия Apache-2.0).
/// Использует регистронезависимые, wide/ascii-строки, hex-шаблоны и регулярные выражения YARA-X.
pub const BUILTIN_DEFAULT_YARA_SOURCE: &str = r#"
rule EICAR_Standard_Test
{
    meta:
        author = "isiSec Security Team"
        description = "Стандартная тестовая сигнатура EICAR"
        severity = "critical"
        license = "Apache-2.0"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        $eicar
}

rule Win32_Ransom_ShadowCopy_Tamper
{
    meta:
        author = "isiSec Security Team"
        description = "Попытка удаления теневых копий Windows (vssadmin / wmic / wbadmin)"
        severity = "critical"
        license = "Apache-2.0"
    strings:
        $vss = "vssadmin" nocase wide ascii
        $del_shadows = "delete shadows" nocase wide ascii
        $wmic_shadow = "shadowcopy delete" nocase wide ascii
        $wbadmin_cat = "wbadmin delete catalog" nocase wide ascii
    condition:
        filesize < 16MB and 2 of them
}

rule Office_Macro_AutoExec_Dropper
{
    meta:
        author = "isiSec Security Team"
        description = "Подозрительный автозапускаемый макрос Office с вызовом оболочки"
        severity = "high"
        license = "Apache-2.0"
    strings:
        $auto1 = "AutoOpen" nocase ascii wide fullword
        $auto2 = "Document_Open" nocase ascii wide fullword
        $wsh = "WScript.Shell" nocase ascii wide
        $ps_enc = /powershell(?:\.exe)?\s+[^\r\n]{0,48}-enc(?:odedcommand)?\b/i
    condition:
        filesize < 16MB and any of ($auto*) and ($wsh or $ps_enc)
}

rule Process_Injection_API_Sequence
{
    meta:
        author = "isiSec Security Team"
        description = "Характерная последовательность Win32 API для внедрения кода в процесс"
        severity = "high"
        license = "Apache-2.0"
    strings:
        $alloc = "VirtualAllocEx" ascii wide fullword
        $write = "WriteProcessMemory" ascii wide fullword
        $thread = "CreateRemoteThread" ascii wide fullword
    condition:
        filesize < 32MB and all of them
}

rule PowerShell_Encoded_Hidden_Download
{
    meta:
        author = "isiSec Security Team"
        description = "Скрытый запуск PowerShell с кодированной командой или загрузчиком"
        severity = "high"
        license = "Apache-2.0"
    strings:
        $ps = /\bpowershell(?:\.exe)?\b/i ascii wide
        $enc = /-enc(?:odedcommand)?\s+[A-Za-z0-9+\/=]{20,}/i ascii wide
        $hidden = /-(?:w|windowstyle)\s+hidden\b/i ascii wide
        $dl = /\b(?:DownloadString|DownloadFile|Invoke-WebRequest)\b/i ascii wide
    condition:
        filesize < 8MB and $ps and (($enc and $hidden) or ($enc and $dl))
}
"#;

/// Слой 2: Компилированный движок сигнатурных правил на базе VirusTotal YARA-X (`yara-x`).
#[derive(Clone)]
pub struct YaraEngine {
    rules_meta: Vec<YaraRule>,
    compiled: Arc<yara_x::Rules>,
    rule_count: usize,
}

impl fmt::Debug for YaraEngine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YaraEngine")
            .field("engine", &"YARA-X")
            .field("rule_count", &self.rule_count)
            .finish()
    }
}

impl YaraEngine {
    /// Компилирует встроенный базовый набор правил YARA-X.
    pub fn with_default_rules() -> Self {
        Self::from_yara_source(BUILTIN_DEFAULT_YARA_SOURCE)
            .expect("Встроенные YARA-X правила обязаны компилироваться без ошибок")
    }

    /// Компилирует текст правил в полном синтаксисе YARA / YARA-X (`Compiler::add_source`).
    pub fn from_yara_source(source: &str) -> Result<Self, String> {
        Self::compile_bundle(Vec::new(), Some(source))
    }

    /// Проверяет и компилирует структурированные правила `YaraRule` через YARA-X без паники.
    pub fn try_compile(rules: Vec<YaraRule>) -> Result<Self, String> {
        if rules.is_empty() {
            return Err("Набор YARA-правил не может быть пустым".into());
        }
        Self::compile_bundle(rules, None)
    }

    /// Компилирует комбинированный пакет обновлений (`yara_rules` + полный `.yar` текст `yara_source`)
    /// в единый экземпляр `yara_x::Rules` до подмены активной базы.
    pub fn compile_bundle(
        rules: Vec<YaraRule>,
        extra_yara_source: Option<&str>,
    ) -> Result<Self, String> {
        let extra = extra_yara_source.map(str::trim).filter(|s| !s.is_empty());
        if rules.is_empty() && extra.is_none() {
            return Err("Набор YARA-правил и исходный код yara_source не могут быть одновременно пустыми".into());
        }

        let mut compiler = yara_x::Compiler::new();

        if !rules.is_empty() {
            let generated_src = rules_to_yara_source(&rules)?;
            compiler
                .add_source(generated_src.as_str())
                .map_err(|e| format!("Ошибка компиляции YARA-X (структурированные правила): {}", e))?;
        }

        if let Some(src) = extra {
            compiler
                .add_source(src)
                .map_err(|e| format!("Ошибка компиляции YARA-X (yara_source): {}", e))?;
        }

        let compiled = compiler.build();
        let rule_count = compiled.iter().count();
        if rule_count == 0 {
            return Err("В скомпилированном наборе YARA-X не найдено ни одного правила".into());
        }

        Ok(Self {
            rules_meta: rules,
            compiled: Arc::new(compiled),
            rule_count,
        })
    }

    pub fn compile(rules: Vec<YaraRule>) -> Self {
        Self::try_compile(rules).expect("Корректная компиляция YARA-X правил")
    }

    pub fn rules(&self) -> &[YaraRule] {
        &self.rules_meta
    }

    pub fn compiled_rule_names(&self) -> Vec<String> {
        self.compiled
            .iter()
            .map(|r| r.identifier().to_string())
            .collect()
    }

    pub fn len(&self) -> usize {
        self.rule_count
    }

    pub fn is_empty(&self) -> bool {
        self.rule_count == 0
    }

    /// Проверяет срез байтов (или содержимое файла) на совпадение с правилами YARA-X.
    /// Для защиты от патологических регулярных выражений выставляется лимит времени скана (2 сек).
    pub fn scan_bytes(&self, data: &[u8]) -> Vec<YaraMatch> {
        let mut scanner = yara_x::Scanner::new(&self.compiled);
        scanner.set_timeout(YARA_SCAN_TIMEOUT);

        let Ok(results) = scanner.scan(data) else {
            return Vec::new();
        };

        let mut matches = Vec::new();
        for rule in results.matching_rules() {
            let rule_name = rule.identifier().to_string();
            let mut description = String::new();
            let mut severity = String::new();

            for (key, value) in rule.metadata() {
                if let yara_x::MetaValue::String(s) = value {
                    if key.eq_ignore_ascii_case("description") {
                        description = s.to_string();
                    } else if key.eq_ignore_ascii_case("severity") {
                        severity = s.to_ascii_lowercase();
                    }
                }
            }

            if description.is_empty() {
                description = format!("YARA-X правило {}", rule_name);
            }
            if !matches!(severity.as_str(), "low" | "medium" | "high" | "critical") {
                severity = "high".to_string();
            }

            let pattern_hits: usize = rule.patterns().map(|p| p.matches().count()).sum();

            matches.push(YaraMatch {
                rule_name,
                description,
                severity,
                matched_count: pattern_hits.max(1),
            });
        }

        matches
    }
}

/// Валидирует исходный код `.yar` через реальный компилятор YARA-X и возвращает число правил.
pub fn validate_yara_source(source: &str) -> Result<usize, String> {
    let engine = YaraEngine::from_yara_source(source)?;
    Ok(engine.len())
}

fn is_valid_yara_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    if name.len() > 128 || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    !matches!(
        name.to_ascii_lowercase().as_str(),
        "rule"
            | "meta"
            | "strings"
            | "condition"
            | "true"
            | "false"
            | "and"
            | "or"
            | "not"
            | "all"
            | "any"
            | "of"
            | "them"
            | "for"
            | "in"
            | "import"
            | "include"
            | "private"
            | "global"
            | "filesize"
            | "entrypoint"
    )
}

fn escape_yara_string_literal(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\t' => out.push(' '),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn format_pattern_literal(bytes: &[u8]) -> String {
    if !bytes.is_empty() && bytes.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        let s = std::str::from_utf8(bytes).unwrap_or("");
        format!("\"{}\" nocase ascii", escape_yara_string_literal(s))
    } else {
        let hex_parts: Vec<String> = bytes.iter().map(|b| format!("{:02X}", b)).collect();
        format!("{{ {} }}", hex_parts.join(" "))
    }
}

fn rules_to_yara_source(rules: &[YaraRule]) -> Result<String, String> {
    let mut seen_names = HashSet::with_capacity(rules.len());
    let mut src = String::new();

    for rule in rules {
        let name = rule.name.trim();
        if !is_valid_yara_identifier(name) {
            return Err(format!("Некорректное имя YARA-правила '{}'", rule.name));
        }
        if !seen_names.insert(name.to_string()) {
            return Err(format!("Дублирующееся имя YARA-правила '{}'", name));
        }
        let sev = rule.severity.trim().to_ascii_lowercase();
        if !matches!(sev.as_str(), "low" | "medium" | "high" | "critical") {
            return Err(format!(
                "Недопустимая критичность '{}' в YARA-правиле '{}'",
                rule.severity, name
            ));
        }
        if rule.patterns.is_empty() {
            return Err(format!("YARA-правило '{}' не содержит ни одного шаблона", name));
        }
        if rule.min_matches == 0 || rule.min_matches > rule.patterns.len() {
            return Err(format!(
                "Некорректный порог совпадений min_matches={} (шаблонов: {}) в правиле '{}'",
                rule.min_matches,
                rule.patterns.len(),
                name
            ));
        }

        src.push_str(&format!("rule {}\n{{\n    meta:\n", name));
        src.push_str(&format!(
            "        description = \"{}\"\n",
            escape_yara_string_literal(&rule.description)
        ));
        src.push_str(&format!("        severity = \"{}\"\n", sev));
        src.push_str("    strings:\n");

        for (idx, pat) in rule.patterns.iter().enumerate() {
            if pat.is_empty() {
                return Err(format!(
                    "Пустой шаблон #{} в YARA-правиле '{}'",
                    idx, name
                ));
            }
            src.push_str(&format!(
                "        $p{} = {}\n",
                idx,
                format_pattern_literal(pat)
            ));
        }

        let cond = if rule.min_matches == rule.patterns.len() {
            "all of them".to_string()
        } else if rule.min_matches == 1 {
            "any of them".to_string()
        } else {
            format!("{} of them", rule.min_matches)
        };
        src.push_str(&format!("    condition:\n        {}\n}}\n\n", cond));
    }

    Ok(src)
}
