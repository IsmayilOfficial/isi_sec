use isisec_engine::yara_engine::YaraEngine;
use isisec_updater::{
    perform_signed_update, rollback_to_previous, validate_and_compile_bundle,
    verify_no_false_positives_on_clean_corpus, SignatureBundle, TrustedKeySet, UpdateClientConfig,
    UpdateOutcome,
};
use std::fs;
use std::path::{Path, PathBuf};

fn print_usage() {
    eprintln!(
        "исиSec Updater CLI\n\
         Использование:\n\
         \tisisec_updater validate-rules <dir_or_file>\n\
         \tisisec_updater validate-bundle <bundle.json> <version> <sequence>\n\
         \tisisec_updater update <manifest_https_url> <db_root> <current_version> <current_sequence>\n\
         \tisisec_updater rollback <db_root>"
    );
}

fn validate_rules_path(target: &Path) -> Result<usize, String> {
    if !target.exists() {
        return Err(format!("Путь правил не найден: {}", target.display()));
    }

    let mut files = Vec::new();
    if target.is_file() {
        files.push(target.to_path_buf());
    } else {
        for entry in fs::read_dir(target).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            if path.is_file() {
                files.push(path);
            }
        }
    }
    files.sort();

    let mut validated_count = 0usize;
    for file in files {
        let ext = file
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "yar" || ext == "yara" {
            let text = fs::read_to_string(&file)
                .map_err(|e| format!("Ошибка чтения {}: {}", file.display(), e))?;
            let compiled = YaraEngine::from_yara_source(&text)
                .map_err(|e| format!("Ошибка компиляции YARA-X {}: {}", file.display(), e))?;
            verify_no_false_positives_on_clean_corpus(&compiled)
                .map_err(|e| format!("Проверка ложных срабатываний {}: {}", file.display(), e))?;
            println!(
                "[OK] YARA-X '{}' -> скомпилировано {} правил (FP-проверка пройдена)",
                file.display(),
                compiled.len()
            );
            validated_count += compiled.len();
        } else if file
            .file_name()
            .and_then(|n| n.to_str())
            .map_or(false, |n| n.ends_with(".bundle.json"))
        {
            let bytes = fs::read(&file)
                .map_err(|e| format!("Ошибка чтения {}: {}", file.display(), e))?;
            let parsed: SignatureBundle = serde_json::from_slice(&bytes)
                .map_err(|e| format!("Ошибка JSON в {}: {}", file.display(), e))?;
            let (_, db, yara) =
                validate_and_compile_bundle(&bytes, &parsed.version, parsed.sequence)
                    .map_err(|e| format!("Ошибка валидации {}: {}", file.display(), e))?;
            verify_no_false_positives_on_clean_corpus(&yara)
                .map_err(|e| format!("Проверка ложных срабатываний {}: {}", file.display(), e))?;
            println!(
                "[OK] Bundle '{}' (v{}, seq={}) -> SHA-256: {}, YARA-X: {} (FP-проверка пройдена)",
                file.display(),
                parsed.version,
                parsed.sequence,
                db.len(),
                yara.len()
            );
            validated_count += db.len() + yara.len();
        }
    }

    if validated_count == 0 {
        return Err(format!(
            "В '{}' не найдено ни одного .yar/.yara или .bundle.json файла для проверки",
            target.display()
        ));
    }
    Ok(validated_count)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        print_usage();
        return;
    }

    match args[1].as_str() {
        "validate-rules" => {
            let target = args
                .get(2)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("rules"));
            match validate_rules_path(&target) {
                Ok(count) => {
                    println!(
                        "[исиSec Updater] Валидация компиляции правил завершена успешно (проверено элементов: {}).",
                        count
                    );
                }
                Err(err) => {
                    eprintln!("[исиSec Updater] ОШИБКА ВАЛИДАЦИИ ПРАВИЛ: {}", err);
                    std::process::exit(1);
                }
            }
        }
        "validate-bundle" => {
            if args.len() < 5 {
                print_usage();
                std::process::exit(2);
            }
            let bundle_path = Path::new(&args[2]);
            let expected_ver = &args[3];
            let expected_seq: u64 = args[4].parse().unwrap_or_else(|_| {
                eprintln!("Некорректный sequence '{}'", args[4]);
                std::process::exit(2);
            });
            let bytes = fs::read(bundle_path).unwrap_or_else(|e| {
                eprintln!("Ошибка чтения {}: {}", bundle_path.display(), e);
                std::process::exit(1);
            });
            match validate_and_compile_bundle(&bytes, expected_ver, expected_seq) {
                Ok((_, db, yara)) => {
                    println!(
                        "[OK] Пакет {} валиден: SHA-256={}, YARA={}",
                        bundle_path.display(),
                        db.len(),
                        yara.len()
                    );
                }
                Err(err) => {
                    eprintln!("[ОШИБКА] {}", err);
                    std::process::exit(1);
                }
            }
        }
        "update" => {
            if args.len() < 6 {
                print_usage();
                std::process::exit(2);
            }
            let manifest_url = args[2].clone();
            let db_root = Path::new(&args[3]);
            let current_ver = &args[4];
            let current_seq: u64 = args[5].parse().unwrap_or(1);
            let cfg = UpdateClientConfig::https_production(
                manifest_url,
                TrustedKeySet::default_release_keys(),
            );
            match perform_signed_update(db_root, current_ver, current_seq, &cfg) {
                Ok(UpdateOutcome::Updated { meta, .. }) => {
                    println!(
                        "[OK] Обновление применено: v{} (seq={}, sha256={}, yara={}, key={})",
                        meta.version,
                        meta.sequence,
                        meta.signatures_count,
                        meta.yara_rules_count,
                        meta.key_id
                    );
                }
                Ok(UpdateOutcome::UpToDate { meta }) => {
                    println!(
                        "[OK] Базы актуальны: v{} (seq={})",
                        meta.version, meta.sequence
                    );
                }
                Err(err) => {
                    eprintln!("[ОШИБКА {}] {}", err.code(), err);
                    std::process::exit(1);
                }
            }
        }
        "rollback" => {
            if args.len() < 3 {
                print_usage();
                std::process::exit(2);
            }
            let db_root = Path::new(&args[2]);
            match rollback_to_previous(db_root) {
                Ok((_, _, meta)) => {
                    println!(
                        "[OK] Выполнен откат к версии v{} (seq={})",
                        meta.version, meta.sequence
                    );
                }
                Err(err) => {
                    eprintln!("[ОШИБКА {}] {}", err.code(), err);
                    std::process::exit(1);
                }
            }
        }
        _ => {
            print_usage();
            std::process::exit(2);
        }
    }
}
