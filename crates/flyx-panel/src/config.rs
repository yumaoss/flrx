use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct PanelConfig {
    pub addr: String,
    pub db_path: PathBuf,
    pub jwt_secret: String,
    pub frontend_dir: PathBuf,
    pub builtin_status_theme_dir: PathBuf,
    pub status_themes_dir: PathBuf,
    pub version: String,
    pub agent_bin_dir: PathBuf,
    pub trusted_proxies: Vec<IpAddr>,
    pub cors_allowed_origins: Vec<String>,
}

impl PanelConfig {
    pub fn from_env() -> Self {
        let addr = std::env::var("SERVER_ADDR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|s| normalize_listen_addr(&s))
            .unwrap_or_else(|| "127.0.0.1:6365".to_string());

        let db_path = std::env::var("DB_PATH")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./data/flyx.db"));

        let data_dir = db_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("./data"));

        // M25: an explicitly configured short JWT_SECRET is brute-forceable
        // offline from any captured token, forging admin sessions. Refuse
        // to start; unset/empty keeps the auto-generated persisted secret.
        let jwt_secret = match validate_jwt_secret(std::env::var("JWT_SECRET").ok()) {
            Ok(secret) => secret,
            Err(msg) => panic!("{msg}"),
        };

        let frontend_dir = std::env::var("FRONTEND_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./vite-frontend/dist"));

        let builtin_status_theme_dir = std::env::var("BUILTIN_STATUS_THEME_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("./vite-frontend/dist-status-theme"));

        let status_themes_dir = std::env::var("STATUS_THEMES_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("themes"));

        let agent_bin_dir = std::env::var("AGENT_BIN_DIR")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| data_dir.join("agent-bin"));

        let version = std::env::var("FLYX_VERSION")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());

        let trusted_proxies = std::env::var("TRUSTED_PROXIES")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .filter_map(|s| s.trim().parse::<IpAddr>().ok())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_else(|| {
                vec![
                    IpAddr::V4(Ipv4Addr::LOCALHOST),
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                ]
            });

        let cors_allowed_origins = std::env::var("CORS_ALLOWED_ORIGINS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        Self {
            addr,
            db_path,
            jwt_secret,
            frontend_dir,
            builtin_status_theme_dir,
            status_themes_dir,
            version,
            agent_bin_dir,
            trusted_proxies,
            cors_allowed_origins,
        }
    }
}

fn normalize_listen_addr(raw: &str) -> String {
    let t = raw.trim();
    if t.starts_with(':') {
        format!("0.0.0.0{t}")
    } else {
        t.to_string()
    }
}

/// Minimum length for an explicitly configured `JWT_SECRET` (bytes).
pub const JWT_SECRET_MIN_BYTES: usize = 32;

/// `None`/empty/whitespace means "not configured": returns empty and the
/// caller falls back to the auto-generated persisted secret. A configured
/// value shorter than 32 bytes is rejected.
pub fn validate_jwt_secret(raw: Option<String>) -> Result<String, String> {
    let Some(raw) = raw else {
        return Ok(String::new());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if trimmed.len() < JWT_SECRET_MIN_BYTES {
        return Err(format!(
            "JWT_SECRET 长度不足: 显式配置时至少 {JWT_SECRET_MIN_BYTES} 字节（当前 {} 字节），             短密钥可被离线爆破伪造管理员 token；请改用随机长密钥（如 openssl rand -hex 32）或取消配置使用自动生成密钥",
            trimmed.len()
        ));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::validate_jwt_secret;

    #[test]
    fn jwt_secret_length_rules() {
        // Unset/empty -> auto-generated path, unchanged.
        assert_eq!(validate_jwt_secret(None).unwrap(), "");
        assert_eq!(validate_jwt_secret(Some(String::new())).unwrap(), "");
        assert_eq!(validate_jwt_secret(Some("   ".into())).unwrap(), "");
        // Short explicit values rejected.
        assert!(validate_jwt_secret(Some("secret".into())).is_err());
        assert!(validate_jwt_secret(Some("a".repeat(31))).is_err());
        // 32+ bytes accepted (install script generates 64 hex chars).
        assert!(validate_jwt_secret(Some("a".repeat(32))).is_ok());
        assert!(validate_jwt_secret(Some("0123456789abcdef".repeat(4))).is_ok());
        // Surrounding whitespace does not count toward length.
        assert!(validate_jwt_secret(Some(format!("  {}  ", "a".repeat(30)))).is_err());
    }
}
