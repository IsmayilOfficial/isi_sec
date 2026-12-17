use serde::{Deserialize, Serialize};
use std::path::Path;

pub const AUTOSTART_REG_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const AUTOSTART_VALUE_NAME: &str = "isiSecDesktop";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AutostartStatus {
    pub enabled: bool,
    pub start_minimized: bool,
    pub registry_key: String,
    pub command_line: Option<String>,
}

/// Формирует безопасную командную строку автозапуска только для установленного бинарного файла исиSec.
pub fn build_autostart_command(exe_path: &Path, start_minimized: bool) -> Result<String, String> {
    let normalized = exe_path
        .to_str()
        .ok_or_else(|| "Некорректная кодировка пути к исполняемому файлу".to_string())?;
    if normalized.is_empty()
        || normalized.len() > 260
        || normalized.starts_with(r"\\")
        || normalized.contains("..")
    {
        return Err("Недопустимый путь автозапуска".into());
    }
    let forbidden = ['"', '\'', '&', '|', ';', '$', '%', '<', '>', '`', '\r', '\n', '\0'];
    if normalized.chars().any(|c| c.is_control() || forbidden.contains(&c)) {
        return Err("Недопустимые символы в пути автозапуска".into());
    }
    let is_exe = exe_path
        .extension()
        .and_then(|e| e.to_str())
        .map_or(false, |ext| ext.eq_ignore_ascii_case("exe"));
    if !is_exe {
        return Err("Автозапуск разрешён только для .exe файла".into());
    }
    if start_minimized {
        Ok(format!("\"{}\" --minimized", normalized))
    } else {
        Ok(format!("\"{}\"", normalized))
    }
}

#[cfg(windows)]
pub fn set_windows_autostart(
    exe_path: &Path,
    enabled: bool,
    start_minimized: bool,
) -> Result<AutostartStatus, String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_SET_VALUE, REG_SZ,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    let subkey_w = to_wide(AUTOSTART_REG_SUBKEY);
    let value_name_w = to_wide(AUTOSTART_VALUE_NAME);
    let mut hkey = HKEY::default();

    unsafe {
        let open_err = RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_SET_VALUE,
            &mut hkey,
        );
        if open_err.is_err() {
            return Err(format!("Не удалось открыть ключ реестра Run: {:?}", open_err));
        }

        let res = if enabled {
            let cmd = build_autostart_command(exe_path, start_minimized)?;
            let cmd_w = to_wide(&cmd);
            let byte_slice = std::slice::from_raw_parts(
                cmd_w.as_ptr() as *const u8,
                cmd_w.len() * std::mem::size_of::<u16>(),
            );
            let set_err = RegSetValueExW(
                hkey,
                PCWSTR(value_name_w.as_ptr()),
                0,
                REG_SZ,
                Some(byte_slice),
            );
            if set_err.is_err() {
                Err(format!("Ошибка записи параметра автозапуска в реестр: {:?}", set_err))
            } else {
                Ok(AutostartStatus {
                    enabled: true,
                    start_minimized,
                    registry_key: format!(r"HKCU\{}\{}", AUTOSTART_REG_SUBKEY, AUTOSTART_VALUE_NAME),
                    command_line: Some(cmd),
                })
            }
        } else {
            let _ = RegDeleteValueW(hkey, PCWSTR(value_name_w.as_ptr()));
            Ok(AutostartStatus {
                enabled: false,
                start_minimized,
                registry_key: format!(r"HKCU\{}\{}", AUTOSTART_REG_SUBKEY, AUTOSTART_VALUE_NAME),
                command_line: None,
            })
        };

        let _ = RegCloseKey(hkey);
        res
    }
}

#[cfg(not(windows))]
pub fn set_windows_autostart(
    exe_path: &Path,
    enabled: bool,
    start_minimized: bool,
) -> Result<AutostartStatus, String> {
    let command_line = if enabled {
        Some(build_autostart_command(exe_path, start_minimized)?)
    } else {
        None
    };
    Ok(AutostartStatus {
        enabled,
        start_minimized,
        registry_key: format!(r"HKCU\{}\{}", AUTOSTART_REG_SUBKEY, AUTOSTART_VALUE_NAME),
        command_line,
    })
}

#[cfg(windows)]
pub fn get_windows_autostart() -> AutostartStatus {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE,
    };

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    let subkey_w = to_wide(AUTOSTART_REG_SUBKEY);
    let value_name_w = to_wide(AUTOSTART_VALUE_NAME);
    let mut hkey = HKEY::default();
    let registry_key = format!(r"HKCU\{}\{}", AUTOSTART_REG_SUBKEY, AUTOSTART_VALUE_NAME);

    unsafe {
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        )
        .is_err()
        {
            return AutostartStatus {
                enabled: false,
                start_minimized: false,
                registry_key,
                command_line: None,
            };
        }

        let mut buf = vec![0u16; 512];
        let mut bytes_len = (buf.len() * std::mem::size_of::<u16>()) as u32;
        let query_res = RegQueryValueExW(
            hkey,
            PCWSTR(value_name_w.as_ptr()),
            None,
            None,
            Some(buf.as_mut_ptr() as *mut u8),
            Some(&mut bytes_len),
        );
        let _ = RegCloseKey(hkey);

        if query_res.is_ok() {
            let units = ((bytes_len as usize) / std::mem::size_of::<u16>()).min(buf.len());
            let cmd = String::from_utf16_lossy(&buf[..units])
                .trim_end_matches('\0')
                .to_string();
            let start_minimized = cmd.contains("--minimized");
            AutostartStatus {
                enabled: true,
                start_minimized,
                registry_key,
                command_line: Some(cmd),
            }
        } else {
            AutostartStatus {
                enabled: false,
                start_minimized: false,
                registry_key,
                command_line: None,
            }
        }
    }
}

#[cfg(not(windows))]
pub fn get_windows_autostart() -> AutostartStatus {
    AutostartStatus {
        enabled: false,
        start_minimized: false,
        registry_key: format!(r"HKCU\{}\{}", AUTOSTART_REG_SUBKEY, AUTOSTART_VALUE_NAME),
        command_line: None,
    }
}
