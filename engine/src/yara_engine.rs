use aho_corasick::AhoCorasick;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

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

/// Слой 2: Компилированный набор сигнатурных YARA-правил на базе Aho-Corasick.
#[derive(Debug, Clone)]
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

    /// Проверяет и компилирует набор YARA-правил без паники. Используется обновлятором и CI.
    pub fn try_compile(rules: Vec<YaraRule>) -> Result<Self, String> {
        if rules.is_empty() {
            return Err("Набор YARA-правил не может быть пустым".into());
        }

        let mut seen_names = HashSet::with_capacity(rules.len());
        let mut flat_patterns = Vec::new();
        let mut pattern_to_rule = Vec::new();

        for (rule_idx, rule) in rules.iter().enumerate() {
            let name = rule.name.trim();
            if name.is_empty()
                || !name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                return Err(format!("Некорректное имя YARA-правила '{}'", rule.name));
            }
            if !seen_names.insert(name.to_string()) {
                return Err(format!("Дублирующееся имя YARA-правила '{}'", name));
            }
            if !matches!(
                rule.severity.trim().to_ascii_lowercase().as_str(),
                "low" | "medium" | "high" | "critical"
            ) {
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

            for (pat_idx, pat) in rule.patterns.iter().enumerate() {
                if pat.is_empty() {
                    return Err(format!(
                        "Пустой шаблон #{} в YARA-правиле '{}'",
                        pat_idx, name
                    ));
                }
                flat_patterns.push(pat.as_slice());
                pattern_to_rule.push((rule_idx, pat_idx));
            }
        }

        let automaton = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&flat_patterns)
            .map_err(|e| format!("Ошибка компиляции автомата YARA Aho-Corasick: {}", e))?;

        Ok(Self {
            rules,
            automaton,
            pattern_to_rule,
        })
    }

    pub fn compile(rules: Vec<YaraRule>) -> Self {
        Self::try_compile(rules).expect("Корректная компиляция YARA Aho-Corasick автомата")
    }

    pub fn rules(&self) -> &[YaraRule] {
        &self.rules
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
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

/// Разбирает текстовые правила формата `.yar` (блоки rule / meta / strings / condition)
/// и валидирует их перед компиляцией.
pub fn parse_yara_text_rules(source: &str) -> Result<Vec<YaraRule>, String> {
    let cleaned = strip_yara_comments(source)?;
    let bytes = cleaned.as_bytes();
    let len = bytes.len();
    let mut pos = 0usize;
    let mut parsed_rules = Vec::new();

    while pos < len {
        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= len {
            break;
        }

        // Допускаем директивы импорта вроде `import "pe"` в начале файла, но проверяем синтаксис
        if cleaned[pos..].starts_with("import")
            && bytes
                .get(pos + 6)
                .map_or(false, |b| b.is_ascii_whitespace())
        {
            pos += 6;
            while pos < len && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= len || bytes[pos] != b'"' {
                return Err("Ожидалась строка модуля после import".into());
            }
            let (_, next_pos) = parse_quoted_literal(&cleaned, pos)?;
            pos = next_pos;
            continue;
        }

        if !cleaned[pos..].starts_with("rule")
            || !bytes
                .get(pos + 4)
                .map_or(false, |b| b.is_ascii_whitespace())
        {
            let snippet: String = cleaned[pos..].chars().take(32).collect();
            return Err(format!(
                "Ожидалось ключевое слово 'rule' в YARA-файле около '{}'",
                snippet.trim()
            ));
        }
        pos += 4;

        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }

        let name_start = pos;
        while pos < len
            && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_' || bytes[pos] == b'-')
        {
            pos += 1;
        }
        let rule_name = cleaned[name_start..pos].trim().to_string();
        if rule_name.is_empty() {
            return Err("Отсутствует имя правила после ключевого слова 'rule'".into());
        }

        // Пропускаем необязательные теги `: tag1 tag2` до открывающей '{'
        while pos < len && bytes[pos] != b'{' {
            if bytes[pos] == b'}' {
                return Err(format!(
                    "Неожиданная закрывающая скобка в заголовке правила '{}'",
                    rule_name
                ));
            }
            pos += 1;
        }
        if pos >= len || bytes[pos] != b'{' {
            return Err(format!("Отсутствует тело '{{ ... }}' у правила '{}'", rule_name));
        }
        pos += 1; // пропустить '{'

        let body_start = pos;
        let mut depth = 1usize;
        let mut in_string = false;
        let mut escaped = false;
        while pos < len && depth > 0 {
            let b = bytes[pos];
            if in_string {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_string = false;
                }
            } else if b == b'"' {
                in_string = true;
            } else if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
                if depth == 0 {
                    break;
                }
            }
            pos += 1;
        }
        if depth != 0 {
            return Err(format!("Незакрытая фигурная скобка в правиле '{}'", rule_name));
        }
        let body = &cleaned[body_start..pos];
        pos += 1; // пропустить '}'

        let rule = parse_yara_rule_body(&rule_name, body)?;
        parsed_rules.push(rule);
    }

    if parsed_rules.is_empty() {
        return Err("В YARA-источнике не найдено ни одного правила".into());
    }

    Ok(parsed_rules)
}

fn strip_yara_comments(source: &str) -> Result<String, String> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < len {
        let ch = source[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if in_string {
            out.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            i += ch_len;
            continue;
        }

        if ch == '"' {
            in_string = true;
            out.push(ch);
            i += ch_len;
        } else if source[i..].starts_with("//") {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
        } else if source[i..].starts_with("/*") {
            i += 2;
            let mut closed = false;
            while i + 1 < len {
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err("Незакрытый блочный комментарий /* ... */ в YARA-правиле".into());
            }
            out.push(' ');
        } else {
            out.push(ch);
            i += ch_len;
        }
    }

    if in_string {
        return Err("Незакрытый строковый литерал в YARA-правиле".into());
    }
    Ok(out)
}

fn parse_quoted_literal(src: &str, start_quote: usize) -> Result<(Vec<u8>, usize), String> {
    let bytes = src.as_bytes();
    if bytes.get(start_quote) != Some(&b'"') {
        return Err("Ожидалась открывающая кавычка '\"'".into());
    }
    let mut i = start_quote + 1;
    let mut out = Vec::new();
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'"' {
            return Ok((out, i + 1));
        }
        if b == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return Err("Незавершённая escape-последовательность в строке YARA".into());
            }
            match bytes[i] {
                b'n' => out.push(b'\n'),
                b'r' => out.push(b'\r'),
                b't' => out.push(b'\t'),
                b'\\' => out.push(b'\\'),
                b'"' => out.push(b'"'),
                b'x' => {
                    if i + 2 >= bytes.len() {
                        return Err("Неполная \\xHH последовательность в YARA-строке".into());
                    }
                    let hex_pair = std::str::from_utf8(&bytes[i + 1..i + 3])
                        .map_err(|_| "Некорректный UTF-8 в \\xHH".to_string())?;
                    let val = u8::from_str_radix(hex_pair, 16)
                        .map_err(|_| format!("Некорректный hex байт \\x{}", hex_pair))?;
                    out.push(val);
                    i += 2;
                }
                other => out.push(other),
            }
            i += 1;
            continue;
        }
        out.push(b);
        i += 1;
    }
    Err("Незакрытая кавычка '\"' в шаблоне YARA".into())
}

fn parse_hex_pattern(src: &str, start_brace: usize) -> Result<(Vec<u8>, usize), String> {
    let bytes = src.as_bytes();
    let mut i = start_brace + 1;
    let mut end_brace = None;
    while i < bytes.len() {
        if bytes[i] == b'}' {
            end_brace = Some(i);
            break;
        }
        i += 1;
    }
    let end = end_brace.ok_or_else(|| "Незакрытая фигурная скобка '{' в hex-шаблоне YARA".to_string())?;
    let inner = src[start_brace + 1..end].trim();
    if inner.is_empty() {
        return Err("Пустой hex-шаблон {} в правиле YARA".into());
    }
    let mut out = Vec::new();
    for tok in inner.split_whitespace() {
        if tok.len() != 2 || !tok.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(format!("Некорректный hex-токен '{}' в шаблоне YARA", tok));
        }
        let val = u8::from_str_radix(tok, 16)
            .map_err(|_| format!("Ошибка разбора hex-байта '{}'", tok))?;
        out.push(val);
    }
    Ok((out, end + 1))
}

fn parse_yara_rule_body(rule_name: &str, body: &str) -> Result<YaraRule, String> {
    let mut description = format!("YARA-правило {}", rule_name);
    let mut severity = "high".to_string();
    let mut patterns: Vec<Vec<u8>> = Vec::new();
    let mut condition_text = String::new();

    #[derive(Copy, Clone, PartialEq, Eq)]
    enum Section {
        None,
        Meta,
        Strings,
        Condition,
    }
    let mut section = Section::None;
    let mut line_iter = body.lines().peekable();

    while let Some(raw_line) = line_iter.next() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == "meta:" {
            section = Section::Meta;
            continue;
        }
        if trimmed == "strings:" {
            section = Section::Strings;
            continue;
        }
        if trimmed == "condition:" {
            section = Section::Condition;
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("meta:") {
            section = Section::Meta;
            if !rest.trim().is_empty() {
                parse_meta_kv(rest.trim(), &mut description, &mut severity);
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("strings:") {
            section = Section::Strings;
            if !rest.trim().is_empty() {
                patterns.push(parse_string_assignment(rule_name, rest.trim())?);
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("condition:") {
            section = Section::Condition;
            if !rest.trim().is_empty() {
                condition_text.push_str(rest.trim());
                condition_text.push(' ');
            }
            continue;
        }

        match section {
            Section::None => {
                return Err(format!(
                    "Неизвестный фрагмент '{}' до секции meta/strings/condition в правиле '{}'",
                    trimmed, rule_name
                ));
            }
            Section::Meta => {
                parse_meta_kv(trimmed, &mut description, &mut severity);
            }
            Section::Strings => {
                patterns.push(parse_string_assignment(rule_name, trimmed)?);
            }
            Section::Condition => {
                condition_text.push_str(trimmed);
                condition_text.push(' ');
            }
        }
    }

    if patterns.is_empty() {
        return Err(format!("В правиле '{}' отсутствует секция strings или шаблоны", rule_name));
    }
    let cond_norm = condition_text.trim().to_ascii_lowercase();
    if cond_norm.is_empty() {
        return Err(format!("В правиле '{}' отсутствует условие condition", rule_name));
    }

    let min_matches = parse_yara_condition(&cond_norm, patterns.len(), rule_name)?;
    Ok(YaraRule {
        name: rule_name.to_string(),
        description,
        severity,
        patterns,
        min_matches,
    })
}

fn parse_meta_kv(line: &str, description: &mut String, severity: &mut String) {
    let Some((k, v)) = line.split_once('=') else {
        return;
    };
    let key = k.trim().to_ascii_lowercase();
    let val = v.trim().trim_matches('"').trim();
    if val.is_empty() {
        return;
    }
    if key == "description" {
        *description = val.to_string();
    } else if key == "severity" && matches!(val.to_ascii_lowercase().as_str(), "low" | "medium" | "high" | "critical") {
        *severity = val.to_ascii_lowercase();
    }
}

fn parse_string_assignment(rule_name: &str, line: &str) -> Result<Vec<u8>, String> {
    let Some((lhs, rhs)) = line.split_once('=') else {
        return Err(format!(
            "Некорректное объявление строки '{}' в правиле '{}'",
            line, rule_name
        ));
    };
    let var = lhs.trim();
    if !var.starts_with('$') || var.len() < 2 {
        return Err(format!(
            "Имя переменной строки '{}' должно начинаться с '$' в правиле '{}'",
            var, rule_name
        ));
    }
    let rhs_trim = rhs.trim();
    if rhs_trim.starts_with('"') {
        let (bytes, _) = parse_quoted_literal(rhs_trim, 0)?;
        if bytes.is_empty() {
            return Err(format!(
                "Пустой строковый шаблон у '{}' в правиле '{}'",
                var, rule_name
            ));
        }
        Ok(bytes)
    } else if rhs_trim.starts_with('{') {
        let (bytes, _) = parse_hex_pattern(rhs_trim, 0)?;
        Ok(bytes)
    } else {
        Err(format!(
            "Неподдерживаемый формат шаблона '{}' в правиле '{}'",
            rhs_trim, rule_name
        ))
    }
}

fn parse_yara_condition(cond: &str, total_patterns: usize, rule_name: &str) -> Result<usize, String> {
    if cond == "all of them" {
        return Ok(total_patterns);
    }
    if cond == "any of them" {
        return Ok(1);
    }
    if let Some(num_part) = cond.strip_suffix(" of them") {
        let n = num_part.trim().parse::<usize>().map_err(|_| {
            format!(
                "Некорректное числовое условие '{}' в правиле '{}'",
                cond, rule_name
            )
        })?;
        if n == 0 || n > total_patterns {
            return Err(format!(
                "Условие '{} of them' выходит за число шаблонов ({}) в правиле '{}'",
                n, total_patterns, rule_name
            ));
        }
        return Ok(n);
    }
    // Поддержка простых булевых условий: `$a`, `$a and $b`, `$a or $b`
    if cond.contains('$') && cond.split_whitespace().all(|t| t.starts_with('$') || t == "and" || t == "or") {
        if cond.contains(" or ") {
            return Ok(1);
        }
        let vars: HashSet<&str> = cond
            .split_whitespace()
            .filter(|t| t.starts_with('$'))
            .collect();
        return Ok(vars.len().max(1).min(total_patterns));
    }
    Err(format!(
        "Неподдерживаемое или синтаксически ошибочное условие '{}' в правиле '{}'",
        cond, rule_name
    ))
}
