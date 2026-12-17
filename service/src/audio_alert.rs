use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path, PathBuf};

const TRUSTED_AUDIO_DIR: &str = r"C:\Program Files\isiSec\assets";

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SoundAlertKind {
    Threat,
    ScanComplete,
    Test,
}

impl SoundAlertKind {
    pub fn from_str(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "threat" => Self::Threat,
            "scan_complete" => Self::ScanComplete,
            _ => Self::Test,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AudioAlertResult {
    pub played: bool,
    pub api: String,
    pub kind: SoundAlertKind,
}

fn validate_trusted_wav_path(path: &Path) -> Result<PathBuf, String> {
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.contains('\0') || raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err("Сетевые UNC-пути и управляющие символы в wav_path запрещены".into());
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("Переходы '..' в wav_path запрещены".into());
    }
    let is_wav = path
        .extension()
        .and_then(|e| e.to_str())
        .map_or(false, |ext| ext.eq_ignore_ascii_case("wav"));
    if !is_wav {
        return Err("Допускаются только локальные .wav файлы".into());
    }

    let meta = fs::symlink_metadata(path)
        .map_err(|_| "Аудиофайл не найден или недоступен".to_string())?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err("Символические ссылки в wav_path запрещены".into());
    }

    let trusted_root = fs::canonicalize(TRUSTED_AUDIO_DIR)
        .map_err(|_| "Доверенный каталог аудиоресурсов не найден".to_string())?;
    let canonical_file =
        fs::canonicalize(path).map_err(|_| "Не удалось разрешить путь к WAV-файлу".to_string())?;
    if !canonical_file.starts_with(&trusted_root) {
        return Err("Путь к WAV-файлу выходит за пределы доверенного каталога исиSec".into());
    }
    Ok(canonical_file)
}

/// Воспроизведение системного звука Windows через нативный API `MessageBeep`
/// или доверенного WAV-файла из каталога исиSec через `PlaySoundW` (winmm).
pub fn play_windows_alert(
    kind: SoundAlertKind,
    wav_path: Option<&Path>,
) -> Result<AudioAlertResult, String> {
    let safe_wav = match wav_path {
        Some(path) => Some(validate_trusted_wav_path(path)?),
        None => None,
    };

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows::core::PCWSTR;
        use windows::Win32::Media::Audio::{
            PlaySoundW, SND_ASYNC, SND_FILENAME, SND_NODEFAULT,
        };
        use windows::Win32::System::Diagnostics::Debug::MessageBeep;
        use windows::Win32::UI::WindowsAndMessaging::{
            MB_ICONASTERISK, MB_ICONHAND, MESSAGEBOX_STYLE,
        };

        if let Some(path) = safe_wav {
            let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
            wide.push(0);
            let ok = unsafe {
                PlaySoundW(
                    PCWSTR(wide.as_ptr()),
                    None,
                    SND_FILENAME | SND_ASYNC | SND_NODEFAULT,
                )
            };
            if ok.as_bool() {
                return Ok(AudioAlertResult {
                    played: true,
                    api: "PlaySoundW".into(),
                    kind,
                });
            }
        }

        let beep_type: MESSAGEBOX_STYLE = match kind {
            SoundAlertKind::Threat => MB_ICONHAND,
            SoundAlertKind::ScanComplete | SoundAlertKind::Test => MB_ICONASTERISK,
        };

        unsafe {
            MessageBeep(beep_type).map_err(|e| format!("Ошибка MessageBeep: {}", e))?;
        }

        return Ok(AudioAlertResult {
            played: true,
            api: "MessageBeep".into(),
            kind,
        });
    }

    #[cfg(not(windows))]
    {
        let _ = safe_wav;
        Ok(AudioAlertResult {
            played: false,
            api: "MessageBeep (Windows-only)".into(),
            kind,
        })
    }
}
