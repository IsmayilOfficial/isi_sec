use argon2::{Algorithm, Argon2, Params, Version};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::db::{SecurityDatabase, SecurityEventRecord};

pub const MIN_PIN_LEN: usize = 4;
pub const MAX_PIN_LEN: usize = 32;
pub const INSTALL_SALT_LEN: usize = 32;
pub const PIN_HASH_LEN: usize = 32;

/// Number of failed PIN attempts allowed before exponential backoff lockout engages.
pub const FREE_ATTEMPTS_BEFORE_LOCKOUT: u32 = 3;
pub const BASE_LOCKOUT_SECS: i64 = 30;
pub const MAX_LOCKOUT_SECS: i64 = 3600;

/// OWASP-aligned Argon2id parameters (19 MiB memory, 2 iterations, 1 lane, 256-bit output).
pub const ARGON2ID_M_COST_KIB: u32 = 19_456;
pub const ARGON2ID_T_COST: u32 = 2;
pub const ARGON2ID_P_COST: u32 = 1;

/// SDDL DACL for the Windows Service (isiSecService):
/// - SY (LocalSystem): full service access
/// - BA (Builtin Administrators): full service access
/// - AU (Authenticated Users): query status/config/dependents & READ_CONTROL only (cannot STOP, PAUSE, DELETE, CHANGE_CONFIG, WRITE_DAC)
/// - IU (Interactive Users): query status/config/dependents & READ_CONTROL only (cannot STOP)
pub const SERVICE_PROTECTION_SDDL: &str =
    "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)(A;;CCLCSWLOCRRC;;;IU)";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TamperStatusPayload {
    pub configured: bool,
    pub enabled: bool,
    pub locked_out: bool,
    pub lockout_remaining_secs: u64,
    pub failed_attempts: u32,
    pub free_attempts_remaining: u32,
    pub next_backoff_secs: u64,
    pub kdf: String,
    pub storage: String,
}

#[derive(Debug, Clone)]
pub enum TamperDecision {
    Allowed,
    NotEnabled,
    Denied {
        code: String,
        message: String,
        retryable: bool,
        lockout_remaining_secs: u64,
        failed_attempts: u32,
    },
}

pub fn generate_install_salt() -> [u8; INSTALL_SALT_LEN] {
    let mut salt = [0u8; INSTALL_SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    salt
}

pub fn validate_pin_format(pin: &str) -> Result<(), String> {
    if pin.len() < MIN_PIN_LEN || pin.len() > MAX_PIN_LEN {
        return Err(format!(
            "PIN-код защиты от изменений должен содержать от {} до {} символов",
            MIN_PIN_LEN, MAX_PIN_LEN
        ));
    }
    if pin != pin.trim() {
        return Err("PIN-код не должен начинаться или заканчиваться пробелом".into());
    }
    if !pin.chars().all(|c| c.is_ascii_graphic() || c == ' ') {
        return Err("PIN-код должен содержать только допустимые печатные ASCII-символы".into());
    }
    Ok(())
}

pub fn hash_pin_argon2id(pin: &str, install_salt: &[u8]) -> Result<Zeroizing<[u8; PIN_HASH_LEN]>, String> {
    if install_salt.len() < 16 {
        return Err("Недостаточная длина соли установки для Argon2id".into());
    }
    let params = Params::new(
        ARGON2ID_M_COST_KIB,
        ARGON2ID_T_COST,
        ARGON2ID_P_COST,
        Some(PIN_HASH_LEN),
    )
    .map_err(|e| format!("Ошибка параметров Argon2id: {}", e))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let pin_bytes = Zeroizing::new(pin.as_bytes().to_vec());
    let mut out = Zeroizing::new([0u8; PIN_HASH_LEN]);
    argon2
        .hash_password_into(&pin_bytes, install_salt, out.as_mut())
        .map_err(|e| format!("Ошибка вычисления хеша Argon2id: {}", e))?;
    Ok(out)
}

pub fn verify_pin_constant_time(
    pin: &str,
    install_salt: &[u8],
    stored_hash: &[u8],
) -> Result<bool, String> {
    if stored_hash.len() != PIN_HASH_LEN {
        return Ok(false);
    }
    let computed = hash_pin_argon2id(pin, install_salt)?;
    Ok(bool::from(computed.as_slice().ct_eq(stored_hash)))
}

/// Computes exponential backoff duration in seconds after `failed_attempts` consecutive failures.
/// Returns 0 for attempts 1..(FREE_ATTEMPTS_BEFORE_LOCKOUT - 1).
/// Starting at failure #3: 30s, #4: 60s, #5: 120s, #6: 240s, ..., capped at 3600s.
pub fn compute_backoff_seconds(failed_attempts: u32) -> i64 {
    if failed_attempts < FREE_ATTEMPTS_BEFORE_LOCKOUT {
        return 0;
    }
    let shift = (failed_attempts - FREE_ATTEMPTS_BEFORE_LOCKOUT).min(10);
    let secs = BASE_LOCKOUT_SECS.saturating_mul(1_i64 << shift);
    secs.min(MAX_LOCKOUT_SECS)
}

pub fn build_tamper_status(db: &SecurityDatabase, now_unix: i64) -> Result<TamperStatusPayload, String> {
    let rec = db
        .ensure_tamper_record(generate_install_salt)
        .map_err(|e| e.to_string())?;
    let remaining = if rec.locked_until_unix > now_unix {
        (rec.locked_until_unix - now_unix) as u64
    } else {
        0
    };
    let locked_out = remaining > 0;
    let free_rem = FREE_ATTEMPTS_BEFORE_LOCKOUT.saturating_sub(rec.failed_attempts);
    let next_backoff = compute_backoff_seconds(rec.failed_attempts.saturating_add(1)).max(0) as u64;

    Ok(TamperStatusPayload {
        configured: rec.pin_hash.is_some(),
        enabled: rec.enabled && rec.pin_hash.is_some(),
        locked_out,
        lockout_remaining_secs: remaining,
        failed_attempts: rec.failed_attempts,
        free_attempts_remaining: free_rem,
        next_backoff_secs: next_backoff,
        kdf: "Argon2id".into(),
        storage: "SQLite".into(),
    })
}

fn log_tamper_security_event(
    db: &SecurityDatabase,
    ts_str: &str,
    now_unix: i64,
    severity: &str,
    title: &str,
    target: &str,
    actor: &str,
    outcome: &str,
    target_section: &str,
) {
    let event = SecurityEventRecord {
        id: format!("srv-{}", uuid::Uuid::new_v4()),
        timestamp: ts_str.to_string(),
        category: "service".to_string(),
        severity: severity.to_string(),
        title: title.to_string(),
        target: target.to_string(),
        process_name: actor.to_string(),
        outcome: outcome.to_string(),
        target_section: target_section.to_string(),
        created_unix: now_unix,
    };
    let _ = db.insert_security_event(&event);
    let _ = db.log_action(ts_str, "tamper", actor, &format!("{} [{}]", title, target));
}

/// Verifies a submitted PIN directly against SQLite (`pin_hash` + `install_salt`) enforcing
/// persistent exponential-backoff lockout.
pub fn verify_submitted_pin(
    db: &SecurityDatabase,
    submitted_pin: Option<&str>,
    require_when_enabled_only: bool,
    now_unix: i64,
    ts_str: &str,
    action_desc: &str,
    target: &str,
    actor: &str,
    target_section: &str,
) -> TamperDecision {
    let rec = match db.ensure_tamper_record(generate_install_salt) {
        Ok(r) => r,
        Err(e) => {
            return TamperDecision::Denied {
                code: "DB_ERROR".into(),
                message: format!("Ошибка чтения параметров защиты от изменений: {}", e),
                retryable: true,
                lockout_remaining_secs: 0,
                failed_attempts: 0,
            }
        }
    };

    let has_pin = rec.pin_hash.is_some();
    if require_when_enabled_only && (!rec.enabled || !has_pin) {
        return TamperDecision::NotEnabled;
    }
    let Some(stored_hash) = rec.pin_hash.as_deref() else {
        return TamperDecision::NotEnabled;
    };

    if now_unix < rec.locked_until_unix {
        let remaining = (rec.locked_until_unix - now_unix) as u64;
        log_tamper_security_event(
            db,
            ts_str,
            now_unix,
            "critical",
            &format!(
                "Заблокирована попытка операции «{}» в период блокировки PIN (осталось {} сек.)",
                action_desc, remaining
            ),
            target,
            actor,
            "Заблокировано",
            target_section,
        );
        return TamperDecision::Denied {
            code: "TAMPER_LOCKED".into(),
            message: format!(
                "Ввод PIN-кода временно заблокирован из-за неудачных попыток. Повторите через {} сек.",
                remaining
            ),
            retryable: true,
            lockout_remaining_secs: remaining,
            failed_attempts: rec.failed_attempts,
        };
    }

    let raw_pin = submitted_pin.unwrap_or("");
    if raw_pin.is_empty() {
        return TamperDecision::Denied {
            code: "PIN_REQUIRED".into(),
            message: format!(
                "Для операции «{}» требуется PIN-код защиты от изменений",
                action_desc
            ),
            retryable: false,
            lockout_remaining_secs: 0,
            failed_attempts: rec.failed_attempts,
        };
    }

    let valid = verify_pin_constant_time(raw_pin, &rec.install_salt, stored_hash).unwrap_or(false);
    if valid {
        if rec.failed_attempts > 0 || rec.locked_until_unix > 0 {
            let _ = db.reset_tamper_failures(ts_str);
        }
        return TamperDecision::Allowed;
    }

    let next_attempts = rec.failed_attempts.saturating_add(1);
    let backoff_secs = compute_backoff_seconds(next_attempts);
    let locked_until = if backoff_secs > 0 {
        now_unix.saturating_add(backoff_secs)
    } else {
        0
    };
    let _ = db.record_tamper_failure(next_attempts, locked_until, now_unix, ts_str);

    if backoff_secs > 0 {
        log_tamper_security_event(
            db,
            ts_str,
            now_unix,
            "critical",
            &format!(
                "Неверный PIN при операции «{}» (попытка #{}): активирована блокировка на {} сек.",
                action_desc, next_attempts, backoff_secs
            ),
            target,
            actor,
            "Заблокировано",
            target_section,
        );
        TamperDecision::Denied {
            code: "TAMPER_LOCKED".into(),
            message: format!(
                "Неверный PIN-код (попытка #{}). Защита заблокирована на {} сек.",
                next_attempts, backoff_secs
            ),
            retryable: true,
            lockout_remaining_secs: backoff_secs as u64,
            failed_attempts: next_attempts,
        }
    } else {
        let rem = FREE_ATTEMPTS_BEFORE_LOCKOUT.saturating_sub(next_attempts);
        log_tamper_security_event(
            db,
            ts_str,
            now_unix,
            "warning",
            &format!(
                "Неверный PIN-код защиты от изменений при операции «{}» (попытка #{}, осталось до блокировки: {})",
                action_desc, next_attempts, rem
            ),
            target,
            actor,
            "Заблокировано",
            target_section,
        );
        TamperDecision::Denied {
            code: "INVALID_PIN".into(),
            message: format!(
                "Неверный PIN-код защиты от изменений (осталось попыток до блокировки: {})",
                rem
            ),
            retryable: false,
            lockout_remaining_secs: 0,
            failed_attempts: next_attempts,
        }
    }
}

/// Hardens the installed Windows Service DACL at runtime so non-administrators cannot stop,
/// pause, delete, or reconfigure `isiSecService`.
#[cfg(windows)]
pub fn harden_service_dacl(service_name: &str) -> Result<(), String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    use windows::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, SetServiceObjectSecurity,
        SC_MANAGER_CONNECT, SERVICE_ALL_ACCESS,
    };

    let sddl_w: Vec<u16> = OsStr::new(SERVICE_PROTECTION_SDDL)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let svc_w: Vec<u16> = OsStr::new(service_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_w.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
        .map_err(|e| format!("ConvertStringSecurityDescriptorToSecurityDescriptorW: {}", e))?;
    }

    struct SdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0 .0.is_null() {
                unsafe {
                    let _ = LocalFree(HLOCAL(self.0 .0));
                }
            }
        }
    }
    let _sd_guard = SdGuard(sd);

    let scm = unsafe {
        OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
            .map_err(|e| format!("OpenSCManagerW: {}", e))?
    };

    let res = unsafe {
        match OpenServiceW(scm, PCWSTR(svc_w.as_ptr()), SERVICE_ALL_ACCESS) {
            Ok(svc) => {
                let set_res = SetServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, sd)
                    .map_err(|e| format!("SetServiceObjectSecurity: {}", e));
                let _ = CloseServiceHandle(svc);
                set_res
            }
            Err(e) => Err(format!("OpenServiceW({}): {}", service_name, e)),
        }
    };
    unsafe {
        let _ = CloseServiceHandle(scm);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_argon2id_hashing_uses_per_install_salt_and_verifies_constant_time() {
        let salt_a = generate_install_salt();
        let salt_b = generate_install_salt();
        assert_ne!(salt_a, salt_b);

        let hash_a = hash_pin_argon2id("482915", &salt_a).unwrap();
        let hash_b = hash_pin_argon2id("482915", &salt_b).unwrap();
        assert_ne!(&*hash_a, &*hash_b, "Different install salts must yield different hashes");

        assert!(verify_pin_constant_time("482915", &salt_a, &*hash_a).unwrap());
        assert!(!verify_pin_constant_time("482916", &salt_a, &*hash_a).unwrap());
    }

    #[test]
    fn test_exponential_backoff_schedule() {
        assert_eq!(compute_backoff_seconds(0), 0);
        assert_eq!(compute_backoff_seconds(1), 0);
        assert_eq!(compute_backoff_seconds(2), 0);
        assert_eq!(compute_backoff_seconds(3), 30);
        assert_eq!(compute_backoff_seconds(4), 60);
        assert_eq!(compute_backoff_seconds(5), 120);
        assert_eq!(compute_backoff_seconds(6), 240);
        assert_eq!(compute_backoff_seconds(12), MAX_LOCKOUT_SECS);
    }
}
