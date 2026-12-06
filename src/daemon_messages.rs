//! Localized operator messages emitted by `bootroot-agent`.

use std::ffi::OsStr;
use std::path::Path;

use anyhow::Result;

use crate::config::AuditStoreReloadRejection;
use crate::locale::Locale;

/// Renders a refused audit-store reload in the daemon's selected locale.
///
/// The daemon's `SIGHUP` loop lives in the `bootroot-agent` binary, which
/// reaches the locale mechanism through this one entry point rather than by
/// spelling the diagnostic itself.
#[must_use]
pub fn audit_store_reload_rejection_message(rejection: &AuditStoreReloadRejection) -> String {
    DaemonMessages::from_environment().audit_store_reload_rejected(rejection)
}

/// Renders an external transport failure in the agent's environment-selected locale.
#[must_use]
pub fn external_tls_failure_message(error: &anyhow::Error) -> Option<String> {
    DaemonMessages::from_environment().external_tls_failure(error)
}

/// The localized messages `bootroot-agent` gives the operator: the
/// unavailable registrar handler's, and the rooted registrar endpoint
/// daemon's refusals.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DaemonMessages {
    locale: Locale,
}

impl DaemonMessages {
    pub(crate) fn external_tls_failure(self, error: &anyhow::Error) -> Option<String> {
        crate::tls::external::external_tls_failure(error).map(|failure| failure.render(self.locale))
    }

    /// Selects messages from `BOOTROOT_LANG`, falling back to English.
    ///
    /// An absent, non-UTF-8, or unsupported value selects English. A locale
    /// used only for diagnostics must not interrupt certificate renewal.
    #[must_use]
    pub(crate) fn from_environment() -> Self {
        Self::from_environment_value(std::env::var_os("BOOTROOT_LANG").as_deref())
    }

    fn from_environment_value(language: Option<&OsStr>) -> Self {
        language
            .and_then(OsStr::to_str)
            .and_then(|language| Self::new(language).ok())
            .unwrap_or_default()
    }

    /// Selects messages for `language`.
    ///
    /// # Errors
    ///
    /// Returns an error when `language` is not a supported locale.
    pub(crate) fn new(language: &str) -> Result<Self> {
        Ok(Self {
            locale: Locale::parse(language)?,
        })
    }

    /// Returns the startup diagnostic for an unmounted audit store.
    ///
    /// The mount gate is compiled only where the registrar endpoint is, so
    /// nothing outside a Linux or test build has anything to say it with.
    #[must_use]
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn audit_store_not_mounted_at_start(self) -> &'static str {
        match self.locale {
            Locale::En => {
                "Registrar endpoint will refuse requests because the audit store is not mounted"
            }
            Locale::Ko => "감사 저장소가 마운트되지 않아 레지스트라 엔드포인트가 요청을 거부합니다",
        }
    }

    /// Returns the per-request diagnostic for an unmounted audit store.
    #[must_use]
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn audit_store_not_mounted_request_refused(self) -> &'static str {
        match self.locale {
            Locale::En => {
                "Registrar endpoint refused a request because the audit store is not mounted"
            }
            Locale::Ko => {
                "감사 저장소가 마운트되지 않아 레지스트라 엔드포인트가 요청을 거부했습니다"
            }
        }
    }

    /// Returns the diagnostic for a reload the mount verdict cannot absorb.
    ///
    /// Carries the setting the operator has to put back and both of its
    /// values, because the running daemon keeps serving the value it started
    /// with and nothing else says which one that is.
    #[must_use]
    pub(crate) fn audit_store_reload_rejected(
        self,
        rejection: &AuditStoreReloadRejection,
    ) -> String {
        let key = rejection.setting().key();
        let running = rejection.running();
        let reloaded = rejection.reloaded();
        match self.locale {
            Locale::En => format!(
                "Reload rejected: {key} changed from {running} to {reloaded}. The audit store's \
                 filesystem mount verdict is fixed for the process lifetime because the activated \
                 endpoint survives reloads, so the running daemon is left as it is. Restart the \
                 service to apply the change."
            ),
            Locale::Ko => format!(
                "리로드를 거부했습니다: {key} 값이 {running}에서 {reloaded}(으)로 바뀌었습니다. \
                 활성화된 엔드포인트가 리로드 이후에도 유지되므로 감사 저장소의 파일 시스템 \
                 마운트 판정은 프로세스 수명 동안 고정됩니다. 따라서 실행 중인 데몬은 그대로 \
                 두었습니다. 변경을 적용하려면 서비스를 다시 시작하세요."
            ),
        }
    }

    /// Returns why a rooted registrar endpoint daemon refuses a config
    /// that carries an `[openbao]` table.
    ///
    /// Read by the daemon at start and on every `SIGHUP`, so a start
    /// that fails and a reload logged as failed both carry it.
    #[must_use]
    pub(crate) fn daemon_config_carries_openbao(self) -> &'static str {
        match self.locale {
            Locale::En => {
                "it carries an [openbao] table, which the registrar endpoint daemon's config never \
                 carries: the fast-poll loop it would arm rewrites files below the secrets \
                 directory by name"
            }
            Locale::Ko => {
                "레지스트라 엔드포인트 데몬의 설정에는 들어가지 않는 [openbao] 테이블이 들어 \
                 있습니다: 이 테이블이 켜는 fast-poll 루프는 secrets 디렉터리 아래의 파일을 \
                 이름으로 다시 씁니다"
            }
        }
    }

    /// Returns the refusal of a CA bundle publish under a cert group
    /// below a `secrets/` another account owns, naming `bundle_path`.
    #[must_use]
    pub(crate) fn rooted_ca_bundle_under_cert_group(self, bundle_path: &Path) -> String {
        let path = bundle_path.display();
        match self.locale {
            Locale::En => format!(
                "refusing to write the CA bundle at {path} under a cert group: a root process \
                 publishes below a secrets directory another account owns only as root"
            ),
            Locale::Ko => format!(
                "인증서 그룹을 지정한 채로 {path}의 CA 번들을 쓰지 않습니다: root 프로세스는 \
                 다른 계정이 소유한 secrets 디렉터리 아래에 root 소유로만 게시합니다"
            ),
        }
    }
}

impl Default for DaemonMessages {
    fn default() -> Self {
        Self { locale: Locale::En }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_store_refusals_are_available_in_both_locales() {
        let english = DaemonMessages::new("en").expect("English is supported");
        let korean = DaemonMessages::new("ko").expect("Korean is supported");

        assert_ne!(
            english.audit_store_not_mounted_at_start(),
            korean.audit_store_not_mounted_at_start()
        );
        assert_ne!(
            english.audit_store_not_mounted_request_refused(),
            korean.audit_store_not_mounted_request_refused()
        );
    }

    #[cfg(unix)]
    #[test]
    fn invalid_environment_language_falls_back_to_english() {
        use std::os::unix::ffi::OsStrExt as _;

        let invalid_utf8 = OsStr::from_bytes(b"\xff");
        let messages = DaemonMessages::from_environment_value(Some(invalid_utf8));

        assert_eq!(
            messages.audit_store_not_mounted_at_start(),
            DaemonMessages::default().audit_store_not_mounted_at_start()
        );
    }

    /// A refused reload is readable in either locale, and each rendering
    /// carries the key and both values the operator needs to put the running
    /// value back or restart the service.
    #[test]
    fn a_refused_reload_is_rendered_with_its_key_and_both_values_in_both_locales() {
        let running = crate::config::RegistrarSettings {
            audit_store_dir: std::path::PathBuf::from("/var/lib/bootroot/audit-store"),
            ..crate::config::RegistrarSettings::default()
        };
        let moved = crate::config::RegistrarSettings {
            audit_store_dir: std::path::PathBuf::from("/srv/bootroot/audit-store"),
            ..running.clone()
        };
        let rejection = crate::config::check_registrar_audit_store_reload(&running, &moved)
            .expect_err("a filesystem store path may not move across a reload");

        let english = DaemonMessages::new("en").expect("English is supported");
        let korean = DaemonMessages::new("ko").expect("Korean is supported");
        let english_message = english.audit_store_reload_rejected(&rejection);
        let korean_message = korean.audit_store_reload_rejected(&rejection);

        assert_ne!(english_message, korean_message);
        for message in [&english_message, &korean_message] {
            assert!(
                message.contains("registrar.audit_store_dir"),
                "the rendering names the setting: {message}"
            );
            assert!(
                message.contains("/var/lib/bootroot/audit-store"),
                "the rendering carries the running value: {message}"
            );
            assert!(
                message.contains("/srv/bootroot/audit-store"),
                "the rendering carries the reloaded value: {message}"
            );
        }
        assert!(!korean_message.is_ascii(), "{korean_message}");

        let enforcement = crate::config::RegistrarSettings {
            audit_store_enforcement: crate::config::AuditStoreEnforcement::Directory,
            ..running.clone()
        };
        let rejection = crate::config::check_registrar_audit_store_reload(&running, &enforcement)
            .expect_err("an enforcement change may not cross a reload");
        for message in [
            english.audit_store_reload_rejected(&rejection),
            korean.audit_store_reload_rejected(&rejection),
        ] {
            assert!(
                message.contains("registrar.audit_store_enforcement")
                    && message.contains("filesystem")
                    && message.contains("directory"),
                "the rendering names the setting and both modes: {message}"
            );
        }
    }

    /// The `bootroot-agent` reload loop reaches the locale mechanism through
    /// the exported entry point, so no English-only literal is left in the
    /// binary for this rejection.
    #[test]
    fn the_exported_entry_point_renders_through_the_daemon_locale() {
        let running = crate::config::RegistrarSettings::default();
        let moved = crate::config::RegistrarSettings {
            audit_store_dir: std::path::PathBuf::from("/srv/bootroot/audit-store"),
            ..running.clone()
        };
        let rejection = crate::config::check_registrar_audit_store_reload(&running, &moved)
            .expect_err("a filesystem store path may not move across a reload");

        let source = include_str!("bin/bootroot-agent.rs");
        assert!(
            source.contains("audit_store_reload_rejection_message(&rejection)"),
            "the reload loop renders the rejection rather than spelling one"
        );
        assert_eq!(
            audit_store_reload_rejection_message(&rejection),
            DaemonMessages::from_environment().audit_store_reload_rejected(&rejection)
        );
    }

    /// The rooted daemon's two refusals read in either locale, and each
    /// rendering keeps what the operator acts on: the `[openbao]` table
    /// it names, or the bundle's path.
    #[test]
    fn rooted_daemon_refusals_are_available_in_both_locales() {
        let english = DaemonMessages::new("en").expect("English is supported");
        let korean = DaemonMessages::new("ko").expect("Korean is supported");

        let (en, ko) = (
            english.daemon_config_carries_openbao(),
            korean.daemon_config_carries_openbao(),
        );
        assert_ne!(en, ko);
        assert!(en.contains("[openbao]") && ko.contains("[openbao]"));
        assert!(!ko.is_ascii(), "{ko}");

        let bundle = Path::new("/srv/secrets/registrar-internal/ca-bundle.pem");
        let (en, ko) = (
            english.rooted_ca_bundle_under_cert_group(bundle),
            korean.rooted_ca_bundle_under_cert_group(bundle),
        );
        assert_ne!(en, ko);
        for message in [&en, &ko] {
            assert!(
                message.contains(&bundle.display().to_string()),
                "the rendering names the bundle"
            );
        }
        assert!(!ko.is_ascii(), "the Korean rendering is not English");
    }

    #[test]
    fn unsupported_environment_language_falls_back_to_english() {
        let messages = DaemonMessages::from_environment_value(Some(OsStr::new("fr")));

        assert_eq!(
            messages.audit_store_not_mounted_request_refused(),
            DaemonMessages::default().audit_store_not_mounted_request_refused()
        );
    }
}
