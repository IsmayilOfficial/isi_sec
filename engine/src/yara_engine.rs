use aho_corasick::AhoCorasick;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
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

/// Слой 2: Компилированный набор сигнатурных YARA-правил на базе Aho-Corasick.
pub struct YaraEngine {
    rules: Vec<YaraRule>,
    automaton: AhoCorasick,
    pattern_to_rule: Vec<(usize, usize)>,
}

impl YaraEngine {
    pub fn with_default_rules() -> Self {
        let rules = vec![
            YaraRule {
                name: "EICAR_Standard_Test".into(),
                description: "Стандартная тестовая сигнатура EICAR".into(),
                severity: "critical".into(),
                patterns: vec![b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*".to_vec()],
                min_matches: 1,
            },
            YaraRule {
                name: "Win32_Ransom_ShadowCopy_Tamper".into(),
                description: "Попытка удаления теневых копий Windows (vssadmin / wmic)".into(),
                severity: "critical".into(),
                patterns: vec![
                    b"vssadmin".to_vec(),
                    b"delete shadows".to_vec(),
                    b"shadowcopy delete".to_vec(),
                    b"wbadmin delete catalog".to_vec(),
                ],
                min_matches: 2,
            },
            YaraRule {
                name: "Office_Macro_AutoExec_Dropper".into(),
                description: "Подозрительный автозапускаемый макрос Office с вызовом оболочки".into(),
                severity: "high".into(),
                patterns: vec![
                    b"AutoOpen".to_vec(),
                    b"Document_Open".to_vec(),
                    b"WScript.Shell".to_vec(),
                    b"powershell -enc".to_vec(),
                ],
                min_matches: 2,
            },
            YaraRule {
                name: "Process_Injection_API_Sequence".into(),
                description: "Характерная последовательность API для внедрения кода в процесс".into(),
                severity: "high".into(),
                patterns: vec![
                    b"VirtualAllocEx".to_vec(),
                    b"WriteProcessMemory".to_vec(),
                    b"CreateRemoteThread".to_vec(),
                ],
                min_matches: 3,
            },
        ];

        Self::compile(rules)
    }

    pub fn compile(rules: Vec<YaraRule>) -> Self {
        let mut flat_patterns = Vec::new();
        let mut pattern_to_rule = Vec::new();

        for (rule_idx, rule) in rules.iter().enumerate() {
            for (pat_idx, pat) in rule.patterns.iter().enumerate() {
                flat_patterns.push(pat.as_slice());
                pattern_to_rule.push((rule_idx, pat_idx));
            }
        }

        let automaton = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&flat_patterns)
            .expect("Корректная компиляция YARA Aho-Corasick автомата");

        Self {
            rules,
            automaton,
            pattern_to_rule,
        }
    }

    /// Проверяет буфер (окно/блок с перекрытием) на совпадение с YARA-правилами.
    pub fn scan_bytes(&self, data: &[u8]) -> Vec<YaraMatch> {
        let mut hit_flags: Vec<Vec<bool>> = self
            .rules
            .iter()
            .map(|r| vec![false; r.patterns.len()])
            .collect();

        for mat in self.automaton.find_iter(data) {
            let (rule_idx, pat_idx) = self.pattern_to_rule[mat.pattern().as_usize()];
            hit_flags[rule_idx][pat_idx] = true;
        }

        let mut matches = Vec::new();
        for (rule_idx, flags) in hit_flags.iter().enumerate() {
            let count = flags.iter().filter(|&&v| v).count();
            let rule = &self.rules[rule_idx];
            if count >= rule.min_matches {
                matches.push(YaraMatch {
                    rule_name: rule.name.clone(),
                    description: rule.description.clone(),
                    severity: rule.severity.clone(),
                    matched_count: count,
                });
            }
        }
        matches
    }
}
