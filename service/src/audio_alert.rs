use serde::{Deserialize, Serialize};
use std::path::Path;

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

/// Воспроизведение системного звука Windows через нативный API `MessageBeep`
/// или пользовательского WAV-файла через `PlaySoundW` (winmm).
pub fn play_windows_alert(
    kind: SoundAlertKind,
    wav_path: Option<&Path>,
) -> Result<AudioAlertResult, String> {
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

        if let Some(path) = wav_path {
            if path.exists() && path.extension().and_then(|e| e.to_str()) == Some("wav") {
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
        let _ = wav_path;
        Ok(AudioAlertResult {
            played: false,
            api: "MessageBeep (Windows-only)".into(),
            kind,
        })
    }
}
