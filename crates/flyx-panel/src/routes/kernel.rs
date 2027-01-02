use crate::kernel::compat::{self, VersionGate};
use crate::kernel::{capabilities_json, generate_ss2022_password};
use crate::kernel::render::{
    accept_proxy_protocol_issue, check_port_overlap, ensure_client_credential_result,
    ensure_inbound_credentials,
    inbound_port_occupancy, normalize_extra, parse_listen_ip, precheck_enabled_inbounds,
    rotate_client_credential, sanitize_kernel_last_error, sync_all_kernels,
    sync_node_kernel, sync_node_port_mux, validate_advanced_extra,
    validate_inbound_combo_pub, wg_fields, WG_ADDRESS_KEYS,
    WG_PEER_ADDRESS_KEYS,
};
use crate::kernel::share::{
    build_share_uri, canonical_cert_pin_hex, parse_import_text_report_split,
    resolve_share_address, ss_subscription_users_enabled, ShareNode,
    CERT_FINGERPRINT_KEYS, CERT_PUBLIC_KEY_FINGERPRINT_KEYS, SERVER_NAMES_KEYS,
    SHADOWTLS_HOST_KEYS, SHADOWTLS_PASSWORD_KEYS, SNI_SCALAR_KEYS,
};
use crate::kernel::subscription::render_surge_proxy_line;
use crate::middleware::AuthUser;
use crate::nft_sync::sync_node_nft_forwards;
use crate::routes::forward::{allocate_port, load_tunnel_hops, rebuild_forward_ports};
use crate::routes::helpers::{
    bool_field, encode_tags_field, err_code, err_msg, i64_field, i64_vec_field, ok, ok_empty,
    parse_tags_vec, resolve_public_host_port, str_field, ApiResult,
};
use crate::routes::monitor::configured_probe_points;
use crate::state::AppState;
use std::collections::HashMap;
use axum::{extract::{Extension, State}, Json};

type InboundUpdateRow = (
    i64, i64, String, String, String, i64, String, i32, String, i64, String, String, String,
    String, i64, String, i64, String, i64, String, i64, i64, i64, String, i64, i64,
);
type PortMuxDetailRow = (i32, String, i64, String, String, i32, String, String, String, String, i64);
type PortMuxListRow = (i64, i32, String, i64, String, String, i32, String, String, String, String, i64);
use chrono::Utc;
use flyx_common::crypto::{generate_reality_keypair, generate_reality_short_id, generate_wireguard_keypair};
use rusqlite::{params, OptionalExtension};
use serde_json::{json, Value};
use std::collections::HashSet;
use tokio::time::Duration;
use uuid::Uuid;

pub async fn kernel_capabilities() -> ApiResult {
    ok(capabilities_json())
}

/// Defense in depth for kernel install/control/logs/precheck:
/// the JWT middleware already default-denies non-admins on these
/// paths, but the handlers re-check so a routing/middleware
/// change can never turn kernel control (start/stop/remove on a
/// node, log read) into a regular-user operation.
fn kernel_admin_denied(auth: &Option<Extension<AuthUser>>) -> Option<ApiResult> {
    match auth {
        Some(Extension(u)) if u.role_id == 0 => None,
        _ => Some(err_code(403, "仅管理员可操作内核")),
    }
}

/// Persisted upstream prerelease marker for one version, as the
/// sync/display gates consume it: only a known `true` counts
/// (unknown does not block stock sync; at install time a known
/// prerelease gates, an unknown flag gates only without an
/// admin covered pin).
fn known_upstream_prerelease(flags_json: &str, kernel_type: &str, version: &str) -> bool {
    crate::kernel::kernel_prerelease_flag(flags_json, kernel_type, version) == Some(true)
}

const KNOWN_KERNEL_TYPES: [&str; 4] = ["xray", "singbox", "snell", "mieru"];

fn kernel_control_action_valid(action: &str) -> bool {
    matches!(action, "start" | "stop" | "restart" | "remove" | "uninstall")
}

/// Kernel start/stop/restart/remove changes the managed-port
/// set (collect joins enabled kernels only), so the confirmed
/// firewall must re-sync or stopped/removed inbounds stay
/// auto-allowed and started ones stay dropped (FW-24).
fn kernel_action_triggers_firewall_sync(action: &str) -> bool {
    matches!(action, "start" | "stop" | "restart" | "remove" | "uninstall")
}

/// inboundCount comes from one GROUP BY subquery joined in, not a
/// COUNT(*) per kernel row (N+1 on the kernel page).
const KERNEL_LIST_SQL_ALL: &str =
    "SELECT k.id, k.node_id, COALESCE(n.name, ''), n.status, k.kernel_type, k.version, k.installed_version, k.status, k.last_error, k.config_hash, k.applied_hash, k.enabled, k.updated_time, COALESCE(ib.cnt, 0), COALESCE(k.binary_version, ''), COALESCE(k.deprecation_warnings, ''), COALESCE(k.version_risk_confirmed_for, '')
     FROM node_kernel k
     LEFT JOIN node n ON n.id = k.node_id
     LEFT JOIN (SELECT kernel_id, COUNT(*) AS cnt FROM node_inbound GROUP BY kernel_id) ib ON ib.kernel_id = k.id
     ORDER BY k.node_id ASC, k.id ASC";
const KERNEL_LIST_SQL_BY_NODE: &str =
    "SELECT k.id, k.node_id, COALESCE(n.name, ''), n.status, k.kernel_type, k.version, k.installed_version, k.status, k.last_error, k.config_hash, k.applied_hash, k.enabled, k.updated_time, COALESCE(ib.cnt, 0), COALESCE(k.binary_version, ''), COALESCE(k.deprecation_warnings, ''), COALESCE(k.version_risk_confirmed_for, '')
     FROM node_kernel k
     LEFT JOIN node n ON n.id = k.node_id
     LEFT JOIN (SELECT kernel_id, COUNT(*) AS cnt FROM node_inbound GROUP BY kernel_id) ib ON ib.kernel_id = k.id
     WHERE k.node_id = ?1 ORDER BY k.id ASC";

pub async fn kernel_list(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId"], 0);
    let rows_with_counts: Vec<(Value, i64)> = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let sql = if node_id > 0 {
            KERNEL_LIST_SQL_BY_NODE
        } else {
            KERNEL_LIST_SQL_ALL
        };

        let Ok(mut stmt) = conn.prepare(sql) else {
            return err_code(-2, "数据库错误");
        };
        let mapper = |r: &rusqlite::Row<'_>| {
            let kid: i64 = r.get(0)?;
            let nid: i64 = r.get(1)?;
            let nname: String = r.get(2)?;
            let ktype: String = r.get(4)?;
            let ver: String = r.get(5)?;
            let inst_ver: String = r.get(6)?;
            let db_status: String = r.get(7)?;
            let last_err: String = r.get(8)?;
            let cfg_hash: String = r.get(9)?;
            let app_hash: String = r.get(10)?;
            let enabled: bool = r.get::<_, i32>(11)? != 0;
            let updated: i64 = r.get(12)?;
            let ib_count: i64 = r.get(13)?;
            let binary_version: String = r.get(14)?;
            let deprecation_warnings: String = r.get(15)?;
            let confirmed_for: String = r.get(16)?;
            Ok((
                kid, nid, nname, ktype, ver, inst_ver, db_status, last_err, cfg_hash, app_hash,
                enabled, updated, ib_count, binary_version, deprecation_warnings, confirmed_for,
            ))
        };

        let raw_rows: Vec<_> = if node_id > 0 {
            stmt.query_map(params![node_id], mapper).ok().map(|it| it.flatten().collect()).unwrap_or_default()
        } else {
            stmt.query_map([], mapper).ok().map(|it| it.flatten().collect()).unwrap_or_default()
        };

        let prerelease_flags =
            crate::db::get_config_value(&conn, crate::kernel::KERNEL_PRERELEASE_FLAGS_KEY)
                .unwrap_or_default();
        raw_rows
            .into_iter()
            .map(|(kid, nid, nname, ktype, ver, inst_ver, db_status, last_err, cfg_hash, app_hash, enabled, updated, ib_count, binary_version, deprecation_warnings, confirmed_for)| {
                // Version-risk prompt for stock rows (over verified
                // maximum / prerelease): display-only, never a
                // teardown. Drift = measured binary version differs
                // from the recorded installed version.
                let needs_confirm = compat::sync_gate_reason(
                    &ktype,
                    &ver,
                    &confirmed_for,
                    known_upstream_prerelease(&prerelease_flags, &ktype, &ver),
                )
                .is_some();
                // The prompt must name the version that needs the
                // decision: an unconfirmed desired version (import
                // shape, installed still in-range) is the blocker,
                // otherwise the installed stock version is.
                let risk_version = if needs_confirm || inst_ver.trim().is_empty() {
                    &ver
                } else {
                    &inst_ver
                };
                let version_risk = compat::version_risk_note(
                    &ktype,
                    risk_version,
                    known_upstream_prerelease(&prerelease_flags, &ktype, risk_version),
                )
                .unwrap_or_default();
                let drift = compat::version_drift(&inst_ver, &binary_version);
                let warnings: Value =
                    serde_json::from_str(&deprecation_warnings).unwrap_or_else(|_| json!([]));
                let item = json!({
                    "id": kid,
                    "nodeId": nid,
                    "nodeName": nname,
                    "kernelType": ktype,
                    "version": ver,
                    "installedVersion": inst_ver,
                    "binaryVersion": binary_version,
                    "versionDrift": drift,
                    "versionRisk": version_risk,
                    "versionNeedsConfirm": needs_confirm,
                    "deprecationWarnings": warnings,
                    "status": db_status,
                    "lastError": sanitize_kernel_last_error(&last_err),
                    "synced": !cfg_hash.is_empty() && cfg_hash == app_hash,
                    "enabled": enabled,
                    "inboundCount": ib_count,
                    "updatedTime": updated,
                });
                (item, nid)
            })
            .collect()
    };

    let online_ids = state.ws.online_node_ids().await;
    let list: Vec<Value> = rows_with_counts
        .into_iter()
        .map(|(mut item, nid)| {
            let online = online_ids.contains(&nid);
            let db_status = item.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let eff_status = if db_status == "pending" || db_status.is_empty() {
                db_status
            } else if !online {
                "offline".to_string()
            } else {
                db_status
            };
            if let Some(obj) = item.as_object_mut() {
                obj.insert("nodeOnline".into(), json!(online));
                obj.insert("status".into(), json!(eff_status));
            }
            item
        })
        .collect();

    ok(json!(list))
}

/// Kernel version strings are spliced into download/API URLs;
/// same charset rule as the agent's `validate_version_str`.
fn valid_kernel_version(version: &str) -> bool {
    let v = version.trim().trim_start_matches('v');
    !v.is_empty()
        && v.len() <= 64
        && !v.contains("..")
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
        && v.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
}

/// Resolve a kernel version and pin its release-archive SHA-256 digests
/// into the `kernel_sha256_overrides` config, so installing "latest" (or
/// a concrete version without a built-in pin) does not require the admin
/// to hand-fill version + hashes. Digests come from the GitHub release
/// API asset metadata at resolve time and are then pinned in config:
/// later installs verify against the stored pin, so a re-published or
/// tampered asset is rejected. An existing admin pin that disagrees
/// with the fetched digest is an explicit override (custom/mirror
/// build): it wins and is never silently overwritten — only a
/// malformed pin/digest/tag is a hard integrity error.
/// Covered-pin decision for a concrete version: `None` = pin
/// does not cover every arch (resolve via GitHub), `Some(Some(
/// flag))` = covered with a persisted prerelease marker (stay
/// offline), `Some(None)` = covered but flag unknown (best-effort
/// learn it from the release; if that fails the admin pin itself
/// is the explicit trust — see `resolve_and_pin_kernel`).
/// Regression guard: this used to return flag=false for every
/// covered pin, bypassing the prerelease confirm gate for
/// no-suffix tags whose marker was already known.
fn covered_pin_flag(
    overrides_json: &str,
    flags_json: &str,
    kernel_type: &str,
    version: &str,
    assets: &[(&str, String)],
) -> Option<Option<bool>> {
    let ver = version.trim().trim_start_matches('v');
    let root: Value = serde_json::from_str(overrides_json).ok()?;
    let covered = assets.iter().all(|(arch, _)| {
        root.get(kernel_type)
            .and_then(|k| k.get(ver))
            .and_then(|v| v.get(arch))
            .and_then(|h| h.as_str())
            .is_some_and(valid_sha256_hex)
    });
    if !covered {
        return None;
    }
    Some(crate::kernel::kernel_prerelease_flag(
        flags_json,
        kernel_type,
        ver,
    ))
}

fn valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Well-formed official asset digest from a release document
/// (`sha256:<64 hex>`), normalized lowercase. Missing asset,
/// missing prefix or malformed digest is `None` — never a
/// digest the pin logic may compare or store.
fn official_asset_digest(release: &Value, asset_name: &str) -> Option<String> {
    let digest = release
        .get("assets")?
        .as_array()?
        .iter()
        .find(|a| a.get("name").and_then(|v| v.as_str()) == Some(asset_name))?
        .get("digest")?
        .as_str()?
        .strip_prefix("sha256:")?;
    valid_sha256_hex(digest).then(|| digest.to_ascii_lowercase())
}

/// Does a covered admin pin explicitly override the official
/// release? True when the release document is for exactly this
/// version and at least one arch's well-formed pin differs from
/// the well-formed official digest: the admin pinned a
/// custom/mirror asset, so the official release's prerelease
/// flag describes an asset they replaced and must not gate the
/// install (regression: xray 26.5.9 is upstream-prerelease, and
/// learning that flag NEEDS_CONFIRM-refused manual-pin installs
/// of the panel's own minimum version). A pin matching the
/// official digests is not an override — a known/learned
/// prerelease flag still needs explicit confirmation there.
fn covered_pin_overrides_official(
    overrides_json: &str,
    kernel_type: &str,
    version: &str,
    assets: &[(&str, String)],
    release: &Value,
) -> bool {
    let ver = version.trim().trim_start_matches('v');
    let Some(tag) = release.get("tag_name").and_then(|v| v.as_str()) else {
        return false;
    };
    if tag.trim_start_matches('v') != ver {
        return false;
    }
    let Ok(root) = serde_json::from_str::<Value>(overrides_json) else {
        return false;
    };
    assets.iter().any(|(arch, pattern)| {
        let pin = root
            .get(kernel_type)
            .and_then(|k| k.get(ver))
            .and_then(|v| v.get(arch))
            .and_then(|h| h.as_str())
            .filter(|h| valid_sha256_hex(h));
        let official = official_asset_digest(release, &pattern.replace("{VER}", ver));
        matches!((pin, official), (Some(pin), Some(official)) if !pin.eq_ignore_ascii_case(&official))
    })
}

/// Merge freshly resolved official digests with any existing
/// admin pin for the same version: a well-formed existing pin
/// wins per arch (explicit override — custom/mirror build),
/// missing archs are filled from the official release, extra
/// pinned archs are preserved. A malformed existing pin is a
/// hard integrity error, never silently replaced.
fn merge_official_hashes_with_admin_pin(
    existing_root: &Value,
    kernel_type: &str,
    resolved: &str,
    official: &serde_json::Map<String, Value>,
) -> Result<serde_json::Map<String, Value>, String> {
    let mut merged = serde_json::Map::new();
    if let Some(existing) = existing_root
        .get(kernel_type)
        .and_then(|k| k.get(resolved))
        .and_then(|v| v.as_object())
    {
        for (arch, hash) in existing {
            let Some(hash) = hash.as_str().filter(|h| valid_sha256_hex(h)) else {
                return Err(format!(
                    "{kernel_type} {resolved} {arch} 已 pin 的 sha256 格式非法（须为 64 位十六进制），拒绝安装，请修正 kernel_sha256_overrides"
                ));
            };
            merged.insert(arch.clone(), json!(hash.to_ascii_lowercase()));
        }
    }
    for (arch, hash) in official {
        merged.entry(arch.clone()).or_insert_with(|| hash.clone());
    }
    Ok(merged)
}

/// Outcome of resolving an install request to a concrete version.
struct ResolvedKernel {
    version: String,
    /// Upstream prerelease flag; `None` = unknown (never read as
    /// "not a prerelease" by the non-covered gate).
    upstream_prerelease: Option<bool>,
    /// Release digests still to pin — pinning is deliberately
    /// deferred to `pin_kernel_hashes`, which the install path
    /// calls only AFTER the version-compat gate passes. Pinning
    /// first would let a NEEDS_CONFIRM answer be bypassed by
    /// resubmitting the resolved concrete version.
    pending_pin: Option<serde_json::Map<String, Value>>,
    /// Hashes already covered by an admin pin for every arch.
    /// The install gate treats an *unknown* flag differently on
    /// this path (`compat::evaluate_version_covered_pin`).
    covered_pin: bool,
    /// Covered pin proven to differ from the official digests
    /// (explicit admin override of the official asset). The
    /// upstream prerelease flag describes the replaced asset,
    /// so the gate must not apply it; semver suffix, over-max,
    /// below-min and known-bad still gate.
    admin_pin_override: bool,
}

/// Prerelease flag learned from a fetched release document, but
/// only when the document is for exactly the requested version:
/// a renamed/redirected tag or a missing/non-bool flag is
/// unknown (`None`), never formal.
fn learned_prerelease_flag(release: &Value, version: &str) -> Option<bool> {
    let tag = release.get("tag_name").and_then(|v| v.as_str())?;
    if tag.trim_start_matches('v') != version.trim().trim_start_matches('v') {
        return None;
    }
    release.get("prerelease").and_then(|v| v.as_bool())
}

/// Persist a learned upstream prerelease flag so later covered-pin
/// installs and the sync/display gates read it offline.
fn persist_prerelease_marker(
    state: &AppState,
    kernel_type: &str,
    version: &str,
    flag: bool,
) -> Result<(), String> {
    let conn = state.db.get().map_err(|_| "数据库错误".to_string())?;
    let existing_flags =
        crate::db::get_config_value(&conn, crate::kernel::KERNEL_PRERELEASE_FLAGS_KEY)
            .unwrap_or_default();
    let merged =
        crate::kernel::merge_kernel_prerelease_flag(&existing_flags, kernel_type, version, flag)?;
    crate::db::set_config_value(&conn, crate::kernel::KERNEL_PRERELEASE_FLAGS_KEY, &merged)
        .map_err(|e| e.to_string())
}

/// Resolve a version against the official release.
///
/// Covered admin pin (concrete version, every arch pinned): the
/// pin is authoritative — a pin differing from the official
/// digest is an explicit admin override (custom/mirror build;
/// the agent verifies the download against the pin), never a
/// hard refusal, and a normal install must keep working
/// offline. The prerelease flag comes from the persisted marker
/// when present; with no marker it is learned best-effort from
/// the release (short timeout) and persisted — unless the pin
/// overrides the official digests, in which case the official
/// flag describes the replaced asset: it neither gates the
/// install nor is persisted as a marker (the sync gate would
/// otherwise block the very asset the admin pinned). A pin
/// matching the official digests keeps the known/learned
/// prerelease confirm gate. A failed/mismatched/flagless lookup
/// leaves the flag unknown and the install gate falls back to
/// the admin pin as explicit trust for this version instead of
/// hard-refusing a normal in-range install for being offline;
/// with a persisted `true` marker and a failed lookup the gate
/// still prompts (override unproven, fail closed).
///
/// Not covered: resolve via GitHub as before; lookup failure is
/// an error (nothing pinned to fall back to) and a release
/// document without a bool flag stays unknown-needs-confirm.
async fn resolve_and_pin_kernel(
    state: &AppState,
    kernel_type: &str,
    version: &str,
) -> Result<ResolvedKernel, String> {
    let (repo, assets): (&str, Vec<(&str, String)>) = match kernel_type {
        "xray" => (
            "XTLS/Xray-core",
            ["64", "arm64-v8a", "32", "arm32-v7a"]
                .iter()
                .map(|a| (*a, format!("Xray-linux-{a}.zip")))
                .collect(),
        ),
        "singbox" => (
            "SagerNet/sing-box",
            ["amd64", "arm64", "armv7", "386"]
                .iter()
                .map(|a| (*a, format!("sing-box-{{VER}}-linux-{a}-musl.tar.gz")))
                .collect(),
        ),
        "mieru" => (
            "enfein/mieru",
            ["amd64", "arm64"]
                .iter()
                .map(|a| (*a, format!("mita_{{VER}}_linux_{a}.tar.gz")))
                .collect(),
        ),
        // Snell has built-in pinned hashes; "latest" resolves to the
        // pinned default so the agent receives a concrete version
        // (it rejects unresolved "latest" at install time).
        "snell" if version.trim().is_empty() || version.trim() == "latest" => {
            return Ok(ResolvedKernel {
                version: "5.0.1".to_string(),
                upstream_prerelease: Some(false),
                pending_pin: None,
                covered_pin: false,
                admin_pin_override: false,
            });
        }
        // Snell concrete versions are catalog-pinned (no GitHub
        // release flag exists to learn); unknown kernel types are
        // refused by the install handler before this runs, and
        // their flag is honestly unknown.
        _ => {
            return Ok(ResolvedKernel {
                version: version.to_string(),
                upstream_prerelease: (kernel_type == "snell").then_some(false),
                pending_pin: None,
                covered_pin: false,
                admin_pin_override: false,
            })
        }
    };
    let want_latest = version.trim().is_empty() || version.trim() == "latest";
    if !want_latest {
        let ver = version.trim().trim_start_matches('v');
        let covered = state.db.get().ok().and_then(|conn| {
            let existing =
                crate::db::get_config_value(&conn, crate::kernel::KERNEL_SHA256_OVERRIDES_KEY)
                    .unwrap_or_default();
            let flags =
                crate::db::get_config_value(&conn, crate::kernel::KERNEL_PRERELEASE_FLAGS_KEY)
                    .unwrap_or_default();
            covered_pin_flag(&existing, &flags, kernel_type, ver, &assets)
                .map(|flag| (flag, existing))
        });
        if let Some((known_flag, overrides_json)) = covered {
            // A known-formal marker needs no lookup. Otherwise
            // best-effort fetch the release: learn the flag when
            // unknown, and check whether the pin explicitly
            // overrides the official digests (then the official
            // prerelease flag does not describe the pinned asset
            // and must not gate). Any lookup failure leaves the
            // flag as known/unknown and the covered-pin gate
            // decides on the admin pin.
            let mut upstream_prerelease = known_flag;
            let mut admin_pin_override = false;
            if known_flag != Some(false) {
                match fetch_github_release(kernel_type, repo, ver, false, true).await {
                    Ok(release) => {
                        admin_pin_override = covered_pin_overrides_official(
                            &overrides_json,
                            kernel_type,
                            ver,
                            &assets,
                            &release,
                        );
                        if known_flag.is_none() {
                            match learned_prerelease_flag(&release, ver) {
                                Some(flag) => {
                                    upstream_prerelease = Some(flag);
                                    // Persist only for an official-
                                    // matching pin: an override pin's
                                    // marker would make the sync gate
                                    // block the admin's own asset.
                                    if !admin_pin_override {
                                        if let Err(e) =
                                            persist_prerelease_marker(state, kernel_type, ver, flag)
                                        {
                                            // The gate below still uses
                                            // the learned flag this time;
                                            // without the marker the next
                                            // install just learns it again.
                                            tracing::warn!(
                                                kernel = kernel_type,
                                                version = %ver,
                                                %e,
                                                "learned prerelease flag but persisting marker failed"
                                            );
                                        }
                                    }
                                }
                                None => {
                                    tracing::warn!(
                                        kernel = kernel_type,
                                        version = %ver,
                                        "covered pin: release document carried no usable prerelease flag; flag unknown"
                                    );
                                }
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(
                            kernel = kernel_type,
                            version = %ver,
                            error = %e.into_message(),
                            "covered pin release lookup failed; flag as persisted/unknown, admin pin is the trust basis"
                        );
                    }
                }
            }
            return Ok(ResolvedKernel {
                version: ver.to_string(),
                upstream_prerelease,
                pending_pin: None,
                covered_pin: true,
                admin_pin_override,
            });
        }
    }
    let (version, upstream_prerelease, pending_pin) =
        resolve_kernel_via_github(state, kernel_type, repo, &assets, version, want_latest)
            .await
            .map_err(ResolveError::into_message)?;
    Ok(ResolvedKernel {
        version,
        upstream_prerelease,
        pending_pin,
        covered_pin: false,
        admin_pin_override: false,
    })
}

/// Release-resolution failure class. `Lookup` = could not
/// obtain/parse the release document; `Hard` = integrity
/// failure (malformed pin/tag/digest, DB). The
/// covered-pin path only ever does a best-effort flag lookup,
/// so neither class can refuse a covered install; the
/// non-covered path surfaces both as install errors.
enum ResolveError {
    Lookup(String),
    Hard(String),
}

impl ResolveError {
    fn into_message(self) -> String {
        match self {
            ResolveError::Lookup(m) | ResolveError::Hard(m) => m,
        }
    }
}

/// Fetch one official release document from the GitHub API.
/// `best_effort` (covered-pin flag learning) uses short timeouts:
/// failure there never refuses the install.
async fn fetch_github_release(
    kernel_type: &str,
    repo: &str,
    version: &str,
    want_latest: bool,
    best_effort: bool,
) -> Result<Value, ResolveError> {
    // The version is spliced into the GitHub API path; restrict
    // its charset so it cannot traverse to another repo/endpoint.
    if !want_latest && !valid_kernel_version(version) {
        return Err(ResolveError::Hard(format!("非法内核版本号: {version}")));
    }
    let url = if want_latest {
        format!("https://api.github.com/repos/{repo}/releases/latest")
    } else {
        format!(
            "https://api.github.com/repos/{repo}/releases/tags/v{}",
            version.trim().trim_start_matches('v')
        )
    };
    // Redirects stay on https://api.github.com (a renamed repo
    // redirect is the only legitimate hop); anything else could
    // feed the pinning code digests from a non-official origin.
    let client = reqwest::Client::builder()
        // Official GitHub API only: never route through an
        // environment proxy (HTTPS_PROXY), matching the other
        // download clients.
        .no_proxy()
        // Best-effort flag learning (covered pin) must not stall
        // an otherwise offline-capable install behind a blackholed
        // network; full resolution keeps the longer budget.
        .connect_timeout(Duration::from_secs(if best_effort { 3 } else { 10 }))
        .read_timeout(Duration::from_secs(if best_effort { 5 } else { 15 }))
        .timeout(Duration::from_secs(if best_effort { 5 } else { 20 }))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            let url = attempt.url();
            if attempt.previous().len() >= 3
                || url.scheme() != "https"
                || url.host_str() != Some("api.github.com")
            {
                attempt.error(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "GitHub API 重定向离开 api.github.com，拒绝跟随",
                ))
            } else {
                attempt.follow()
            }
        }))
        .user_agent(concat!("flyx-panel/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| ResolveError::Lookup(e.to_string()))?;
    let mut resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| ResolveError::Lookup(format!("查询 {kernel_type} 官方 Release 失败: {e}")))?;
    if !resp.status().is_success() {
        return Err(ResolveError::Lookup(format!(
            "查询 {kernel_type} 官方 Release 失败: HTTP {}（版本不存在或 GitHub API 限流）",
            resp.status()
        )));
    }
    // Streamed with a hard cap: resp.json() would buffer an
    // unbounded body into panel memory.
    const MAX_RELEASE_JSON_BYTES: usize = 8 * 1024 * 1024;
    if resp
        .content_length()
        .is_some_and(|len| len > MAX_RELEASE_JSON_BYTES as u64)
    {
        return Err(ResolveError::Lookup("官方 Release 响应体过大，拒绝解析".into()));
    }
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ResolveError::Lookup(format!("读取 {kernel_type} 官方 Release 失败: {e}")))?
    {
        if body.len() + chunk.len() > MAX_RELEASE_JSON_BYTES {
            return Err(ResolveError::Lookup("官方 Release 响应体过大，拒绝解析".into()));
        }
        body.extend_from_slice(&chunk);
    }
    let release: Value = serde_json::from_slice(&body)
        .map_err(|e| ResolveError::Lookup(format!("解析 {kernel_type} Release 信息失败: {e}")))?;
    Ok(release)
}

/// Official-release resolution: concrete version, upstream
/// prerelease flag (`None` when the release JSON carries no
/// bool flag), and digests still to pin after the compat gate.
async fn resolve_kernel_via_github(
    state: &AppState,
    kernel_type: &str,
    repo: &str,
    assets: &[(&str, String)],
    version: &str,
    want_latest: bool,
) -> Result<(String, Option<bool>, Option<serde_json::Map<String, Value>>), ResolveError> {
    let release = fetch_github_release(kernel_type, repo, version, want_latest, false).await?;
    // Missing/non-bool flag is unknown, never false.
    let upstream_prerelease = release.get("prerelease").and_then(|v| v.as_bool());
    let tag = release
        .get("tag_name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ResolveError::Hard("Release 信息缺少 tag_name".into()))?;
    let resolved = tag.trim_start_matches('v').to_string();
    if !valid_kernel_version(&resolved) {
        return Err(ResolveError::Hard(format!("官方 Release tag 格式非法: {tag}")));
    }
    if release.get("assets").and_then(|v| v.as_array()).is_none() {
        return Err(ResolveError::Hard("Release 信息缺少 assets".into()));
    }
    let conn = state
        .db
        .get()
        .map_err(|_| ResolveError::Hard("数据库错误".to_string()))?;
    let existing = crate::db::get_config_value(&conn, crate::kernel::KERNEL_SHA256_OVERRIDES_KEY)
        .unwrap_or_default();
    let root: Value = if existing.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(&existing).map_err(|e| {
            ResolveError::Hard(format!("现有 kernel_sha256_overrides 不是合法 JSON: {e}"))
        })?
    };
    let mut hashes = serde_json::Map::new();
    for (arch, pattern) in assets {
        let name = pattern.replace("{VER}", &resolved);
        match official_asset_digest(&release, &name) {
            // Never pin a malformed digest: it would poison the
            // overrides config and fail every later install
            // closed with a confusing hash mismatch. An arch the
            // admin already pinned needs no official digest —
            // the pin is the explicit override for that asset.
            Some(digest) => {
                hashes.insert(arch.to_string(), json!(digest));
            }
            None => {
                let pinned = root
                    .get(kernel_type)
                    .and_then(|k| k.get(&resolved))
                    .and_then(|v| v.get(arch))
                    .and_then(|h| h.as_str())
                    .is_some_and(valid_sha256_hex);
                if !pinned {
                    return Err(ResolveError::Hard(format!(
                        "官方 Release 缺少 {name} 的 sha256 digest 或格式非法，无法 pin"
                    )));
                }
            }
        }
    }
    // Existing admin pin wins per arch over the official digest
    // (explicit override); missing archs fill from official.
    let hashes = merge_official_hashes_with_admin_pin(&root, kernel_type, &resolved, &hashes)
        .map_err(ResolveError::Hard)?;
    Ok((resolved, upstream_prerelease, Some(hashes)))
}

/// Persist release digests resolved by `resolve_and_pin_kernel`
/// into the overrides config, together with the upstream
/// prerelease flag learned from the same release (when known),
/// so the covered-pin path and the sync gate can read it later
/// without consulting GitHub. Called only after the compat gate
/// passed (see there); re-merges at write time so a concurrent
/// admin pin of different digests wins and is never overwritten.
fn pin_kernel_hashes(
    state: &AppState,
    kernel_type: &str,
    resolved: &str,
    hashes: serde_json::Map<String, Value>,
    upstream_prerelease: Option<bool>,
) -> Result<(), String> {
    let conn = state.db.get().map_err(|_| "数据库错误".to_string())?;
    let existing = crate::db::get_config_value(&conn, crate::kernel::KERNEL_SHA256_OVERRIDES_KEY)
        .unwrap_or_default();
    let mut root: Value = if existing.trim().is_empty() {
        json!({})
    } else {
        serde_json::from_str(&existing)
            .map_err(|e| format!("现有 kernel_sha256_overrides 不是合法 JSON: {e}"))?
    };
    let hashes = merge_official_hashes_with_admin_pin(&root, kernel_type, resolved, &hashes)?;
    let Some(root_obj) = root.as_object_mut() else {
        return Err("现有 kernel_sha256_overrides 不是 JSON 对象".to_string());
    };
    let kt = kernel_type.trim().to_ascii_lowercase();
    let entry = root_obj.entry(kt.clone()).or_insert_with(|| json!({}));
    let Some(entry_obj) = entry.as_object_mut() else {
        return Err(format!("现有 kernel_sha256_overrides 中 {kt} 不是 JSON 对象"));
    };
    entry_obj.insert(resolved.to_string(), Value::Object(hashes));
    crate::db::set_config_value(
        &conn,
        crate::kernel::KERNEL_SHA256_OVERRIDES_KEY,
        &root.to_string(),
    )
    .map_err(|e| e.to_string())?;
    if let Some(flag) = upstream_prerelease {
        // Marker write failure is explicit, not swallowed: the
        // digests are pinned, but without the marker the next
        // covered-pin install re-learns the flag best-effort
        // instead of reading it offline.
        persist_prerelease_marker(state, kernel_type, resolved, flag)
            .map_err(|e| format!("已 pin 哈希但记录 prerelease 标志失败: {e}"))?;
    }
    tracing::info!(kernel = kernel_type, version = %resolved, "pinned kernel release sha256 digests");
    Ok(())
}

pub async fn kernel_install(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Some(denied) = kernel_admin_denied(&auth) {
        return denied;
    }
    let node_id = i64_field(&req, &["nodeId"], 0);
    let kernel_type = str_field(&req, &["kernelType", "type"]).trim().to_ascii_lowercase();
    let version = {
        let v = str_field(&req, &["version"]).trim().to_string();
        if v.is_empty() { "latest".into() } else { v }
    };
    if node_id <= 0 || kernel_type.is_empty() {
        return err_msg("服务器和内核类型不能为空");
    }
    // Unknown kernel types / malformed versions used to land as a
    // node_kernel row first and only fail at sync, leaving a
    // polluted record the precheck then had to report forever.
    if !KNOWN_KERNEL_TYPES.contains(&kernel_type.as_str()) {
        return err_msg(format!(
            "不支持的内核类型: {kernel_type}（可选 {}）",
            KNOWN_KERNEL_TYPES.join("/")
        ));
    }
    if version != "latest" && !valid_kernel_version(&version) {
        return err_msg(format!("非法内核版本号: {version}"));
    }
    {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        match conn.query_row(
            "SELECT COUNT(*) FROM node WHERE id = ?1",
            params![node_id],
            |r| r.get::<_, i64>(0),
        ) {
            Ok(1) => {}
            Ok(_) => return err_msg("服务器不存在，未安装内核"),
            Err(e) => return err_code(-2, format!("数据库错误: {e}")),
        }
    }
    // "latest" (or an unpinned concrete version) is resolved against the
    // official release and pinned; the admin never hand-fills hashes.
    let requested_latest = version == "latest";
    let ResolvedKernel {
        version,
        upstream_prerelease,
        pending_pin,
        covered_pin,
        admin_pin_override,
    } = match resolve_and_pin_kernel(&state, &kernel_type, &version).await {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    // Version-compat gate (API-enforced, UI mirrors it): known-bad
    // and below-minimum versions are hard-refused; above the
    // verified maximum or a known prerelease needs explicit
    // confirmRisk. `latest` resolving above the maximum prompts
    // with the resolved version instead of silently installing
    // it — the NEEDS_CONFIRM marker lets the UI resubmit the
    // concrete version with confirmation. An unknown flag gates
    // only on the non-covered path; a covered admin pin is
    // explicit trust for that version and installs offline
    // (over-max / suffix still gate there, and a known
    // prerelease gates when the pin matches the official
    // digests — an override pin replaced that asset, so its
    // official prerelease flag does not apply).
    let confirm_risk = bool_field(&req, &["confirmRisk", "confirm_risk"], false);
    let gate_flag = if admin_pin_override {
        None
    } else {
        upstream_prerelease
    };
    let gate = if covered_pin {
        compat::evaluate_version_covered_pin(&kernel_type, &version, gate_flag)
    } else {
        compat::evaluate_version(&kernel_type, &version, gate_flag)
    };
    match gate {
        VersionGate::Blocked(reason) => return err_msg(reason),
        VersionGate::NeedsConfirm(reasons) if !confirm_risk => {
            return err_msg(format!(
                "NEEDS_CONFIRM:{}。{}如确认安装，请勾选确认后重试{}",
                version,
                reasons.join("；"),
                if requested_latest {
                    format!("（latest 已解析为 {version}，确认后将安装该具体版本）")
                } else {
                    String::new()
                }
            ));
        }
        _ => {}
    }
    // Gate passed: only now pin the resolved digests (see
    // resolve_and_pin_kernel for the bypass this ordering closes).
    if let Some(hashes) = pending_pin {
        if let Err(e) =
            pin_kernel_hashes(&state, &kernel_type, &version, hashes, upstream_prerelease)
        {
            return err_msg(e);
        }
    }
    // An override-pin install that waived the official
    // prerelease flag records the version as confirmed, so a
    // pre-existing prerelease marker cannot make the sync gate
    // block the admin's own pinned asset right after install.
    let confirmed_for = if confirm_risk || (admin_pin_override && upstream_prerelease == Some(true))
    {
        version.clone()
    } else {
        String::new()
    };

    let kernel_id = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let now = Utc::now().timestamp_millis();
        // Confirmed write: an ignored failure here used to fall
        // through to the pre-existing row and report the old
        // version as installed.
        match conn.execute(
            "INSERT INTO node_kernel (node_id, kernel_type, version, status, enabled, version_risk_confirmed_for, created_time, updated_time)
             VALUES (?1, ?2, ?3, 'pending', 1, ?5, ?4, ?4)
             ON CONFLICT(node_id, kernel_type) DO UPDATE SET version = excluded.version, enabled = 1, version_risk_confirmed_for = excluded.version_risk_confirmed_for, updated_time = excluded.updated_time",
            params![node_id, kernel_type, version, now, confirmed_for],
        ) {
            Ok(1) => {}
            Ok(_) => return err_code(-2, "保存内核记录失败：未写入任何行"),
            Err(e) => return err_code(-2, format!("保存内核记录失败: {e}")),
        }
        match conn.query_row(
            "SELECT id, version FROM node_kernel WHERE node_id = ?1 AND kernel_type = ?2",
            params![node_id, kernel_type],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
        ) {
            Ok((id, stored)) if stored == version => id,
            Ok(_) => return err_code(-2, "保存内核记录失败：写后校验版本不一致"),
            Err(e) => return err_code(-2, format!("保存内核记录后读取失败: {e}")),
        }
    };

    if kernel_id <= 0 {
        return err_code(-2, "保存内核记录失败");
    }
    if state.ws.is_node_online(node_id).await {
        if let Err(e) = sync_node_kernel(&state, kernel_id).await {
            return err_msg(format!("安装/同步内核失败: {e}"));
        }
        ok(json!({ "id": kernel_id }))
    } else {
        // Saved but not installed: say so instead of plain success.
        ok_with_sync_error(
            json!({ "id": kernel_id }),
            Some(format!(
                "节点 {node_id} 离线，内核记录已保存但尚未安装（上线后需重新同步）"
            )),
        )
    }
}

pub async fn kernel_versions(Json(req): Json<Value>) -> ApiResult {
    let ktype = str_field(&req, &["kernelType", "type"]).to_ascii_lowercase();
    let rule = compat::compat_rule(&ktype);
    let (verified_max, min_version) = match &rule {
        Some(rule) => (
            format!(
                "{}.{}",
                rule.verified_max_minor.0, rule.verified_max_minor.1
            ),
            rule.min.unwrap_or("").to_string(),
        ),
        None => (String::new(), String::new()),
    };
    let annotate = |version: &str| {
        let risk = compat::version_risk_note(&ktype, version, false).unwrap_or_default();
        json!({
            "version": version,
            "prerelease": compat::parse_kernel_version(version)
                .is_some_and(|v| v.is_prerelease()),
            "verifiedMax": verified_max,
            "minVersion": min_version,
            "versionRisk": risk,
        })
    };
    let versions: Vec<Value> = match ktype.as_str() {
        "snell" => vec![annotate("5.0.1"), annotate("6.0.0"), annotate("4.1.1")],
        _ => vec![annotate("latest")],
    };
    ok(json!(versions))
}

pub async fn kernel_control(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Some(denied) = kernel_admin_denied(&auth) {
        return denied;
    }
    let id = i64_field(&req, &["id"], 0);
    let action = str_field(&req, &["action"]).trim().to_ascii_lowercase();
    // Validate parameters before touching the DB/agent: an
    // unsupported action must be refused as such even when the
    // kernel id is also wrong, and never reach the node.
    if id <= 0 {
        return err_msg("内核 ID 不能为空");
    }
    if !kernel_control_action_valid(&action) {
        return err_msg("不支持的内核操作（start/stop/restart/remove）");
    }
    let (node_id, ktype, desired_version, installed_version, confirmed_for, known_prerelease) = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let row: Option<(i64, String, String, String, String)> = conn
            .query_row(
                "SELECT node_id, kernel_type, version, installed_version, COALESCE(version_risk_confirmed_for, '') FROM node_kernel WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .ok()
            .flatten();
        let Some((nid, kt, ver, inst, confirmed)) = row else {
            return err_msg("内核记录不存在");
        };
        let flags =
            crate::db::get_config_value(&conn, crate::kernel::KERNEL_PRERELEASE_FLAGS_KEY)
                .unwrap_or_default();
        let known = known_upstream_prerelease(&flags, &kt, &ver);
        (nid, kt, ver, inst, confirmed, known)
    };
    // Starting/restarting must not bypass the version-compat
    // gate: when the binary already on the node IS the desired
    // version (e.g. swapped in by a disabled apply, or a restored
    // row on a node that already runs it) and that version is
    // known-bad or still unconfirmed, refuse before the agent
    // stops anything. Stop/remove stay allowed (revocation), and
    // starting a different, already-installed stock version is
    // not torn down by a pending desired-version decision.
    if matches!(action.as_str(), "start" | "restart") {
        let norm = |v: &str| v.trim().trim_start_matches('v').to_string();
        if !installed_version.trim().is_empty()
            && norm(&installed_version) == norm(&desired_version)
        {
            if let Some(reason) = compat::sync_gate_reason(
                &ktype,
                &desired_version,
                &confirmed_for,
                known_prerelease,
            ) {
                return err_msg(reason);
            }
        }
    }
    let now = Utc::now().timestamp_millis();

    if action == "remove" || action == "uninstall" {
        // Agent-side removal outcome is reported, not swallowed:
        // the panel rows are deleted either way (operator intent),
        // but a failed/offline agent removal means the binary and
        // its inbounds may still be running on the node.
        let mut sync_error: Option<String> = None;
        if state.ws.is_node_online(node_id).await {
            match state
                .ws
                .send_command(
                    node_id,
                    "KernelControl",
                    json!({ "type": ktype, "action": "remove" }),
                    Duration::from_secs(15),
                )
                .await
            {
                Ok(r) if r.success => {}
                Ok(r) => sync_error = Some(format!("节点上移除内核失败: {}", r.message)),
                Err(e) => sync_error = Some(format!("节点上移除内核失败: {e}")),
            }
        } else {
            sync_error = Some(format!(
                "节点 {node_id} 离线，面板记录已删除但节点上的内核未移除（上线后仍可能运行）"
            ));
        }
        let delete_result = (|| -> Result<(Vec<i64>, Vec<i64>), String> {
            let mut conn = state.db.get().map_err(|_| "数据库错误".to_string())?;
            let tx = conn
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| format!("数据库事务开启失败: {e}"))?;
            let ib_ids: Vec<i64> = {
                let mut stmt = tx
                    .prepare("SELECT id FROM node_inbound WHERE kernel_id = ?1")
                    .map_err(|e| format!("删除内核失败，未删除: {e}"))?;
                let mapped = stmt
                    .query_map(params![id], |r| r.get::<_, i64>(0))
                    .map_err(|e| format!("删除内核失败，未删除: {e}"))?;
                mapped
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| format!("删除内核失败，未删除: {e}"))?
            };
            let mut relay_nodes: Vec<i64> = Vec::new();
            for ibid in &ib_ids {
                let relays: Vec<(i64, i64)> = {
                    let mut stmt = tx
                        .prepare(
                            "SELECT nir.forward_id, COALESCE(fp.node_id, 0)
                             FROM node_inbound_relay nir
                             LEFT JOIN forward_port fp ON fp.forward_id = nir.forward_id
                             WHERE nir.inbound_id = ?1 AND nir.managed = 1",
                        )
                        .map_err(|e| format!("删除内核失败，未删除: {e}"))?;
                    let mapped = stmt
                        .query_map(params![ibid], |r| {
                            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
                        })
                        .map_err(|e| format!("删除内核失败，未删除: {e}"))?;
                    mapped
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| format!("删除内核失败，未删除: {e}"))?
                };
                for (fid, nid) in relays {
                    if nid > 0 && !relay_nodes.contains(&nid) {
                        relay_nodes.push(nid);
                    }
                    for sql in [
                        "DELETE FROM forward_port WHERE forward_id = ?1",
                        "DELETE FROM nft_rule_binding WHERE forward_id = ?1",
                        "DELETE FROM forward_unblock_pending WHERE forward_id = ?1",
                        "DELETE FROM nft_counter_state WHERE forward_id = ?1",
                        "DELETE FROM forward WHERE id = ?1",
                    ] {
                        tx.execute(sql, params![fid])
                            .map_err(|e| format!("删除内核失败，未删除: {e}"))?;
                    }
                }
                for sql in [
                    "DELETE FROM node_inbound_counter WHERE inbound_id = ?1",
                    "DELETE FROM node_inbound_relay WHERE inbound_id = ?1",
                    "DELETE FROM inbound_probe_result WHERE inbound_id = ?1",
                ] {
                    tx.execute(sql, params![ibid])
                        .map_err(|e| format!("删除内核失败，未删除: {e}"))?;
                }
                for table in ["subscription", "node_group"] {
                    crate::routes::subscription::prune_id_refs(&tx, table, "inbound_ids", *ibid)
                        .map_err(|e| format!("清理{table}入站引用失败，未删除: {e}"))?;
                }
            }
            tx.execute("DELETE FROM node_inbound WHERE kernel_id = ?1", params![id])
                .map_err(|e| format!("删除内核失败，未删除: {e}"))?;
            match tx.execute("DELETE FROM node_kernel WHERE id = ?1", params![id]) {
                Ok(1) => {}
                Ok(_) => return Err("内核记录不存在，未删除".to_string()),
                Err(e) => return Err(format!("删除内核失败，未删除: {e}")),
            }
            tx.commit()
                .map_err(|e| format!("提交内核删除失败: {e}"))?;
            Ok((ib_ids, relay_nodes))
        })();
        let (removed_inbound_ids, relay_nodes) = match delete_result {
            Ok(v) => v,
            Err(e) => return err_code(-2, e),
        };
        // Managed relay forwards were deleted with the kernel; make
        // the entry nodes drop their nft DNAT rules and re-render any
        // kernels chaining to the removed inbounds.
        let mut extra_sync_errors: Vec<String> = Vec::new();
        for nid in relay_nodes {
            if is_external_node(&state, nid) {
                continue;
            }
            if !state.ws.is_node_online(nid).await {
                extra_sync_errors.push(format!(
                    "节点 {nid} 离线，中继转发规则未下发删除（节点仍运行旧规则）"
                ));
            } else if let Err(e) = sync_node_nft_forwards(&state, nid).await {
                extra_sync_errors.push(format!("中继转发规则下发删除失败: {e}"));
            }
        }
        for ibid in removed_inbound_ids {
            extra_sync_errors.extend(sync_chain_referencers(&state, ibid).await);
        }
        // Panel records are gone: managed ports of this kernel
        // must leave the firewall even if agent-side removal
        // reported an error (FW-24).
        crate::routes::firewall::spawn_sync_node_firewall_if_confirmed(
            state.clone(),
            node_id,
        );
        return ok_with_sync_error(
            json!({ "id": id, "removed": true }),
            merge_sync_errors(sync_error, extra_sync_errors),
        );
    }

    let resp = state
        .ws
        .send_command(
            node_id,
            "KernelControl",
            json!({ "type": ktype, "action": action }),
            Duration::from_secs(20),
        )
        .await;
    match resp {
        Ok(r) if r.success => {
            let data = r.data.unwrap_or_else(|| json!({}));
            let agent_running = data.get("running").and_then(|v| v.as_bool());
            let agent_error = data
                .get("error")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            // If start/restart failed inside the agent, it returns success=true
            // with running=false and error=<reason>; never mark a dead kernel as running.
            if action != "stop" && agent_running == Some(false) {
                let err_text = if agent_error.is_empty() {
                    "内核启动失败，进程未运行".to_string()
                } else {
                    agent_error.to_string()
                };
                if let Ok(conn) = state.db.get() {
                    let _ = conn.execute(
                        "UPDATE node_kernel SET status = 'error', last_error = ?1, updated_time = ?2 WHERE id = ?3",
                        params![err_text, now, id],
                    );
                }
                return err_msg(err_text);
            }
            // Persisted enabled/status is what survives a panel
            // restart; an unrecorded stop would resurrect the
            // kernel on the next sync under a success report.
            let new_status = match action.as_str() {
                "stop" => "stopped",
                _ => "running",
            };
            let enabled = if action == "stop" { 0 } else { 1 };
            let persisted = (|| -> Result<(), String> {
                let conn = state.db.get().map_err(|_| "数据库错误".to_string())?;
                match conn.execute(
                    "UPDATE node_kernel SET status = ?1, enabled = ?2, last_error = '', updated_time = ?3 WHERE id = ?4",
                    params![new_status, enabled, now, id],
                ) {
                    Ok(1) => Ok(()),
                    Ok(_) => Err("内核记录不存在，状态未保存".to_string()),
                    Err(e) => Err(format!("内核状态保存失败: {e}")),
                }
            })();
            match persisted {
                Ok(()) => {
                    if kernel_action_triggers_firewall_sync(&action) {
                        crate::routes::firewall::spawn_sync_node_firewall_if_confirmed(
                            state.clone(),
                            node_id,
                        );
                    }
                    ok(data)
                }
                Err(e) => ok_with_sync_error(
                    data,
                    Some(format!("节点已执行 {action}，但{e}（重启后状态可能回退）")),
                ),
            }
        }
        Ok(r) => err_msg(r.message),
        Err(e) => err_msg(e.to_string()),
    }
}

pub async fn kernel_logs(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    if let Some(denied) = kernel_admin_denied(&auth) {
        return denied;
    }
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("内核 ID 不能为空");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT node_id, kernel_type FROM node_kernel WHERE id = ?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten();
    let Some((node_id, ktype)) = row else {
        return err_msg("内核记录不存在");
    };
    drop(conn);

    match state
        .ws
        .send_command(
            node_id,
            "KernelControl",
            json!({ "type": ktype, "action": "logs", "lines": 150 }),
            Duration::from_secs(10),
        )
        .await
    {
        Ok(r) if r.success => ok(r.data.unwrap_or_else(|| json!({ "logs": [] }))),
        Ok(r) => err_msg(r.message),
        Err(e) => err_msg(e.to_string()),
    }
}


/// Read-only stock check: every enabled local inbound through the
/// same validation render runs, all problems listed (render itself
/// stops at the first and blocks the whole kernel sync). Lets the
/// operator clean legacy rows before/after an upgrade instead of
/// discovering them one `last_error` at a time.
/// Authoritative counting口径 for precheck issues, computed
/// server-side so every client counts the same way: `issueCount`
/// is per-problem (one inbound can carry several),
/// `affectedInboundCount` is distinct inboundId>0,
/// `kernelLevelIssueCount` is inboundId==0 entries (download
/// spec / stats port / port-mux), and `affectedKernelCount`
/// dedupes those by (node, kernel, type) — port-mux issues all
/// share kernelId 0, so deduping on kernelId alone would collapse
/// different nodes' mux problems into one. `checked` is only the
/// enabled inbounds on enabled kernels; it is the scope, never
/// the denominator of the issue counts (orphan/mux/kernel-level
/// issues sit outside it).
fn precheck_summary(checked: usize, issues: &[Value]) -> Value {
    let mut affected_inbounds: HashSet<i64> = HashSet::new();
    let mut affected_kernels: HashSet<(i64, i64, String)> = HashSet::new();
    let (mut sync_block, mut start_failure, mut notice, mut other) = (0usize, 0usize, 0usize, 0usize);
    let mut kernel_level = 0usize;
    for issue in issues {
        let inbound_id = issue.get("inboundId").and_then(|v| v.as_i64()).unwrap_or(0);
        if inbound_id > 0 {
            affected_inbounds.insert(inbound_id);
        } else {
            kernel_level += 1;
            affected_kernels.insert((
                issue.get("nodeId").and_then(|v| v.as_i64()).unwrap_or(0),
                issue.get("kernelId").and_then(|v| v.as_i64()).unwrap_or(0),
                issue
                    .get("kernelType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            ));
        }
        match issue.get("category").and_then(|v| v.as_str()) {
            Some("sync-block") => sync_block += 1,
            Some("start-failure") => start_failure += 1,
            Some("notice") => notice += 1,
            _ => other += 1,
        }
    }
    json!({
        "checked": checked,
        "issueCount": issues.len(),
        "affectedInboundCount": affected_inbounds.len(),
        "kernelLevelIssueCount": kernel_level,
        "affectedKernelCount": affected_kernels.len(),
        "byCategory": {
            "syncBlock": sync_block,
            "startFailure": start_failure,
            "notice": notice,
            "other": other,
        },
        // Honest coverage boundary: what a clean precheck does
        // NOT prove. Render-side validation is covered (combo
        // incl. fingerprint/gecko/congestion aliases, malformed
        // stock JSON, kernel-type spelling, pinned download
        // spec, whitelist incl. relay /0, hop conflicts, stats
        // port, chain targets, Snell version mixing/empty PSK,
        // SS empty password, fallbacks inconsistency, same-node
        // port conflicts, port-mux stock, orphan inbounds); the
        // items below need the node/agent or a real sync. A
        // clean precheck is not a guarantee the rendered config
        // starts: only a real sync proves that.
        "coverage": {
            "scope": "启用内核上的启用入站（另含孤儿入站与启用端口复用）；禁用内核与禁用入站不检查",
            "notCovered": [
                "禁用内核/禁用入站的存量问题（启用后才同步、才检查）",
                "外部/远程源节点（不在本机内核渲染范围内）",
                "节点在线状态与 agent 实际下发/应用结果",
                "内核二进制实际下载（仅校验 pinned 下载规格存在，不联网下载）",
                "节点上证书文件存在性/过期与 ACME 实际签发",
                "内核进程实际启动结果（端口被节点上其他进程占用等运行时冲突）",
            ],
        },
    })
}

/// Cap on issues returned in one precheck response. Counts in
/// the summary are computed on the full set before truncation,
/// so the banner totals stay exact while a pathological stock
/// (thousands of broken inbounds, each with several issues and
/// long reasons) cannot produce an unbounded response the
/// inbound page then renders as thousands of DOM rows. The
/// frontend already renders "list incomplete" when
/// issueCount > listed; `truncated`/`listedCount` make it
/// explicit for other clients.
const PRECHECK_ISSUES_CAP: usize = 200;
const PRECHECK_REASON_CAP: usize = 512;

fn truncate_precheck_issues(issues: Vec<Value>) -> (Vec<Value>, bool) {
    let truncated = issues.len() > PRECHECK_ISSUES_CAP;
    let listed = issues
        .into_iter()
        .take(PRECHECK_ISSUES_CAP)
        .map(|mut issue| {
            if let Some(reason) = issue.get("reason").and_then(|v| v.as_str()) {
                if reason.chars().count() > PRECHECK_REASON_CAP {
                    let cut: String = reason.chars().take(PRECHECK_REASON_CAP).collect();
                    issue["reason"] = json!(format!("{cut}…（已截断）"));
                }
            }
            issue
        })
        .collect();
    (listed, truncated)
}

pub async fn inbound_precheck(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
) -> ApiResult {
    if let Some(denied) = kernel_admin_denied(&auth) {
        return denied;
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    match precheck_enabled_inbounds(&conn) {
        Ok((checked, issues)) => {
            // Summary counts the full set; only the listed
            // issues are capped.
            let mut summary = precheck_summary(checked, &issues);
            let (listed, truncated) = truncate_precheck_issues(issues);
            if let Some(obj) = summary.as_object_mut() {
                obj.insert("listedCount".into(), json!(listed.len()));
                obj.insert("truncated".into(), json!(truncated));
                obj.insert("issues".into(), json!(listed));
            }
            ok(summary)
        }
        Err(e) => err_code(-2, e),
    }
}

pub async fn inbound_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn
        .prepare(
            "SELECT ib.id, ib.kernel_id, COALESCE(k.kernel_type, 'external'), COALESCE(k.status, ''),
                    ib.node_id, COALESCE(n.name, ''), COALESCE(n.server_ip, ''), ib.name, ib.protocol,
                    ib.listen, ib.port, ib.transport, ib.security, ib.settings, ib.extra,
                    ib.share_address_mode, ib.share_host, ib.share_port, ib.mux_port, ib.remark,
                    ib.relay_only, ib.accept_proxy_protocol, ib.relay_whitelist, ib.whitelist_extra,
                    ib.enabled, ib.upload_bytes, ib.download_bytes, ib.created_time, ib.updated_time,
                    ib.source_id, COALESCE(rs.name, ''), ib.outbound_id, ib.split_rules, ib.default_block,
                    ib.rate_up_mbps, ib.rate_down_mbps, ib.outbound_ip_strategy, ib.tags,
                    (SELECT COUNT(*) FROM node_inbound_relay r WHERE r.inbound_id = ib.id),
                    pr.ok, pr.skipped, pr.latency_ms, pr.loss_pct, pr.error, pr.checked_at,
                    COALESCE(n.server_ip_v4, ''), COALESCE(n.server_ip_v6, '')
             FROM node_inbound ib
             LEFT JOIN node_kernel k ON k.id = ib.kernel_id
             LEFT JOIN node n ON n.id = ib.node_id
             LEFT JOIN remote_source rs ON rs.id = ib.source_id
             LEFT JOIN inbound_probe_result pr ON pr.inbound_id = ib.id
             ORDER BY ib.inx ASC, ib.id ASC",
        )
    else {
        return err_code(-2, "数据库错误");
    };

    let items: Vec<Value> = stmt
        .query_map([], |r| {
            let id: i64 = r.get(0)?;
            let source_id: i64 = r.get(29)?;
            let settings: Value = serde_json::from_str(&r.get::<_, String>(13)?).unwrap_or_else(|_| json!({}));
            let transport: Value = serde_json::from_str(&r.get::<_, String>(11)?).unwrap_or_else(|_| json!({}));
            let mut security: Value = serde_json::from_str(&r.get::<_, String>(12)?).unwrap_or_else(|_| json!({}));
            mask_acme_credentials(&mut security);
            let extra_str: String = r.get(14)?;
            let server_ip: String = r.get(6)?;
            let share_host: String = r.get(16)?;
            let share_mode: String = r.get(15)?;
            let (eff_addr, share_fell_back) = resolve_share_address(
                &share_mode,
                &share_host,
                &server_ip,
                &r.get::<_, String>(45)?,
                &r.get::<_, String>(46)?,
            );
            Ok(json!({
                "id": id,
                "kernelId": r.get::<_, i64>(1)?,
                "kernelType": r.get::<_, String>(2)?,
                "kernelStatus": r.get::<_, String>(3)?,
                "external": source_id > 0 || r.get::<_, i64>(1)? == 0,
                "nodeId": r.get::<_, i64>(4)?,
                "nodeName": r.get::<_, String>(5)?,
                "nodeServerIp": server_ip,
                "name": r.get::<_, String>(7)?,
                "protocol": r.get::<_, String>(8)?,
                "listen": r.get::<_, String>(9)?,
                "port": r.get::<_, i64>(10)?,
                "network": "tcp,udp",
                "settings": settings,
                "transport": transport,
                "security": security,
                "extra": ({
                    let v = normalize_extra(
                        &serde_json::from_str(&extra_str).unwrap_or_else(|_| json!({})),
                    );
                    if v.as_object().is_some_and(|o| o.is_empty()) {
                        String::new()
                    } else {
                        serde_json::to_string_pretty(&v).unwrap_or_default()
                    }
                }),
                "shareAddressMode": share_mode,
                "shareAddress": eff_addr,
                "shareAddressFallback": share_fell_back,
                "shareHost": share_host,
                "sharePort": r.get::<_, i64>(17)?,
                "muxPort": r.get::<_, i64>(18)?,
                "remark": r.get::<_, String>(19)?,
                "relayOnly": r.get::<_, i32>(20)? != 0,
                "relayCount": r.get::<_, i64>(38)?,
                "acceptProxyProtocol": r.get::<_, i32>(21)? != 0,
                "relayWhitelist": r.get::<_, i32>(22)? != 0,
                "whitelistExtra": r.get::<_, String>(23)?,
                "enabled": r.get::<_, i32>(24)? != 0,
                "uploadBytes": r.get::<_, i64>(25)?,
                "downloadBytes": r.get::<_, i64>(26)?,
                "createdTime": r.get::<_, i64>(27)?,
                "updatedTime": r.get::<_, i64>(28)?,
                "sourceId": source_id,
                "sourceName": r.get::<_, String>(30)?,
                "outboundId": r.get::<_, i64>(31)?,
                "splitRules": serde_json::from_str::<Value>(&r.get::<_, String>(32)?).unwrap_or_else(|_| json!([])),
                "defaultBlock": r.get::<_, i32>(33)? != 0,
                "rateUpMbps": r.get::<_, i32>(34)?,
                "rateDownMbps": r.get::<_, i32>(35)?,
                "outboundIpStrategy": r.get::<_, String>(36)?,
                "tags": parse_tags_vec(&r.get::<_, String>(37)?),
                "probe": match r.get::<_, Option<i64>>(44)? {
                    Some(checked_at) if checked_at > 0 => json!({
                        "ok": r.get::<_, Option<i32>>(39)?.unwrap_or(0) != 0,
                        "skipped": r.get::<_, Option<i32>>(40)?.unwrap_or(0) != 0,
                        "latencyMs": r.get::<_, Option<f64>>(41)?,
                        "lossPct": r.get::<_, Option<f64>>(42)?,
                        "error": r.get::<_, Option<String>>(43)?.unwrap_or_default(),
                        "checkedAt": checked_at,
                    }),
                    // Never probed (e.g. just created): skipped
                    // placeholder, not null — frontend reads probe.ok.
                    _ => json!({
                        "ok": false,
                        "skipped": true,
                        "checkedAt": 0,
                    }),
                },
            }))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();

    ok(json!(items))
}

/// VLESS Encryption: when the UI toggle is on it sends
/// `decryption: "auto"` (or `vlessEncryption: true`) without a key.
/// Generate the ML-KEM-768 key pair on the node (its installed Xray
/// binary, `xray vlessenc`) and store both halves in settings:
/// `decryption` for the server inbound, `encryption` for clients
/// (share links / subscriptions / mihomo preview). An existing stored
/// pair is kept, so edits don't rotate keys silently.
///
/// Reconcile the submitted halves against the stored row first.
/// Returns `Ok(true)` only when a fresh pair must be generated on
/// the node. The edit shapes that must never silently rotate or
/// downgrade:
/// - pair submitted: kept verbatim;
/// - decryption-only edit of the stored decryption: the stored
///   pair is restored, or — when the stock row itself is
///   decryption-only — the decryption is kept as-is (no new pair,
///   clients keep working; subscriptions skip the node until the
///   client half is supplied);
/// - encryption-only edit matching the stored client half: the
///   stored decryption is restored; supplying the missing client
///   half for a decryption-only row pairs the two;
/// - a *new* decryption (or encryption) submitted without its
///   paired half is an explicit error, never overwritten by the
///   stored pair and never silently re-keyed;
/// - `decryption: "none"` is an explicit off, even when a stale
///   `encryption` or the toggle rides along.
fn reconcile_vless_encryption(
    settings: &mut Value,
    cur_settings: Option<&Value>,
) -> Result<bool, String> {
    let valid = |v: Option<&Value>| {
        v.and_then(|x| x.as_str())
            .map(str::trim)
            .is_some_and(|x| x.starts_with("mlkem768x25519plus."))
    };
    let text = |v: Option<&Value>| {
        v.and_then(|x| x.as_str()).map(str::trim).unwrap_or("").to_string()
    };
    let dec = text(settings.get("decryption"));
    let enc = text(settings.get("encryption"));
    // The bare toggle in any stored spelling (bool, 0/1,
    // "true"/"false"/...): reading only `as_bool` silently
    // dropped a `"true"` flag and saved plaintext VLESS.
    // A malformed flag is an explicit error, never guessed.
    let toggle = match settings.get("vlessEncryption") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => match n.as_i64() {
            Some(0) => false,
            Some(1) => true,
            _ => return Err("settings.vlessEncryption 必须是布尔值".into()),
        },
        Some(Value::String(t)) => match t.trim().to_ascii_lowercase().as_str() {
            "" | "0" | "false" | "no" | "off" | "none" => false,
            "1" | "true" | "yes" | "on" => true,
            _ => return Err("settings.vlessEncryption 必须是布尔值".into()),
        },
        Some(_) => return Err("settings.vlessEncryption 必须是布尔值".into()),
    };
    let cur_dec = cur_settings.map(|c| text(c.get("decryption"))).unwrap_or_default();
    let cur_enc = cur_settings.map(|c| text(c.get("encryption"))).unwrap_or_default();
    let cur_dec_valid = valid(cur_settings.and_then(|c| c.get("decryption")));
    let cur_enc_valid = valid(cur_settings.and_then(|c| c.get("encryption")));
    let dec_valid = valid(settings.get("decryption"));
    let enc_valid = valid(settings.get("encryption"));

    // Malformed (non-string) halves are validate_inbound_combo's
    // to reject by field name; do not paper over them here.
    for key in ["decryption", "encryption"] {
        if matches!(settings.get(key), Some(v) if !v.is_null() && !v.is_string()) {
            if let Some(obj) = settings.as_object_mut() {
                obj.remove("vlessEncryption");
            }
            return Ok(false);
        }
    }

    if dec.eq_ignore_ascii_case("none") {
        // Explicit off wins over a stale client half and the toggle.
        if let Some(obj) = settings.as_object_mut() {
            obj.remove("vlessEncryption");
            obj.remove("encryption");
            obj.insert("decryption".into(), json!("none"));
        }
        return Ok(false);
    }
    if let Some(obj) = settings.as_object_mut() {
        obj.remove("vlessEncryption");
    }

    if dec_valid && enc_valid {
        return Ok(false);
    }
    if dec_valid {
        // Decryption-only submission. An invalid non-empty client
        // half is left for combo validation to reject.
        if !enc.is_empty() && !enc.eq_ignore_ascii_case("none") {
            return Ok(false);
        }
        if cur_dec_valid && cur_dec == dec {
            if cur_enc_valid {
                settings["encryption"] = json!(cur_enc);
            } else if let Some(obj) = settings.as_object_mut() {
                // Stock decryption-only row: keep it exactly,
                // never generate a replacement pair on edit.
                obj.remove("encryption");
            }
            return Ok(false);
        }
        return Err(
            "提交了新的 VLESS Encryption decryption 但缺少配对的 encryption，已拒绝保存（不会用存量密钥覆盖，也不会静默换钥）；请同时提交配对的 encryption，或清空 decryption 后开启 Encryption 重新生成"
                .into(),
        );
    }
    if enc_valid {
        // Encryption-only submission. A garbage decryption is left
        // for combo validation; "auto"/absent means "pair it up".
        if !dec.is_empty() && dec != "auto" {
            return Ok(false);
        }
        if cur_enc_valid && cur_enc == enc && cur_dec_valid {
            settings["decryption"] = json!(cur_dec);
            return Ok(false);
        }
        if cur_dec_valid && !cur_enc_valid {
            // Operator supplies the missing client half for a
            // decryption-only row: keep both, no downgrade.
            settings["decryption"] = json!(cur_dec);
            return Ok(false);
        }
        return Err(
            "提交了 VLESS Encryption encryption 但缺少配对的 decryption，已拒绝保存（不会用存量密钥覆盖，也不会静默换钥）；请同时提交配对的 decryption，或清空 encryption 后开启 Encryption 重新生成"
                .into(),
        );
    }
    if dec == "auto" || toggle {
        if cur_dec_valid && cur_enc_valid {
            // Toggle stayed on across an edit: keep the stored pair.
            settings["decryption"] = json!(cur_dec);
            settings["encryption"] = json!(cur_enc);
            return Ok(false);
        }
        if toggle && dec != "auto" && cur_dec_valid && !cur_enc_valid {
            // Edit of a decryption-only row with the toggle on and
            // no explicit regeneration request: keep the decryption.
            settings["decryption"] = json!(cur_dec);
            if let Some(obj) = settings.as_object_mut() {
                obj.remove("encryption");
            }
            return Ok(false);
        }
        if toggle && dec != "auto" && cur_enc_valid && !cur_dec_valid {
            return Err(
                "存量入站只有 VLESS Encryption encryption、缺少 decryption，无法配对，已拒绝保存；请提交配对的 decryption，或关闭 Encryption 后重新开启生成新密钥对"
                    .into(),
            );
        }
        // Explicit "auto" (or a fresh toggle with nothing stored)
        // is the one shape that generates a new pair.
        return Ok(true);
    }
    // No halves, no toggle: Encryption off (or an invalid half
    // combo validation will reject). Nothing to reconcile.
    Ok(false)
}

async fn ensure_vless_encryption(
    state: &AppState,
    node_id: i64,
    protocol: &str,
    settings: &mut Value,
    cur_settings: Option<&Value>,
) -> Result<(), String> {
    if protocol != "vless" {
        return Ok(());
    }
    if !reconcile_vless_encryption(settings, cur_settings)? {
        return Ok(());
    }
    if node_id <= 0 {
        return Err("启用 VLESS Encryption 需要先选择服务器".into());
    }
    if !state.ws.is_node_online(node_id).await {
        return Err("节点离线，无法生成 VLESS Encryption 密钥（需节点在线且已安装 Xray）".into());
    }
    let resp = state
        .ws
        .send_command(node_id, "GenerateVlessEncryption", json!({}), Duration::from_secs(30))
        .await
        .map_err(|e| format!("生成 VLESS Encryption 密钥失败: {e}"))?;
    if !resp.success {
        return Err(format!("生成 VLESS Encryption 密钥失败: {}", resp.message));
    }
    let data = resp.data.ok_or("生成 VLESS Encryption 密钥失败: 节点无返回")?;
    let (decryption, encryption) = (
        data.get("decryption").and_then(|v| v.as_str()).unwrap_or(""),
        data.get("encryption").and_then(|v| v.as_str()).unwrap_or(""),
    );
    if !decryption.starts_with("mlkem768x25519plus.")
        || !encryption.starts_with("mlkem768x25519plus.")
    {
        return Err("生成 VLESS Encryption 密钥失败: 节点返回的密钥串无效".into());
    }
    settings["decryption"] = json!(decryption);
    settings["encryption"] = json!(encryption);
    Ok(())
}

/// Parse the advanced-config field from a create/update payload.
/// The form sends a JSON string; API clients may send an object.
/// Absent means "keep existing" on update / empty on create. The
/// stored form is always the canonical object JSON text.
fn parse_extra_payload(req: &Value, existing: Option<&str>) -> Result<String, String> {
    match req.get("extra") {
        None => Ok(existing
            .map(|e| normalize_extra(&serde_json::from_str(e).unwrap_or_else(|_| json!({}))).to_string())
            .unwrap_or_else(|| "{}".into())),
        Some(Value::Null) => Ok("{}".into()),
        Some(Value::String(text)) => {
            let text = text.trim();
            if text.is_empty() {
                return Ok("{}".into());
            }
            let parsed: Value = serde_json::from_str(text)
                .map_err(|_| "高级配置不是合法的 JSON".to_string())?;
            if !parsed.is_object() {
                return Err("高级配置必须是 JSON 对象".into());
            }
            validate_advanced_extra(&parsed)?;
            Ok(parsed.to_string())
        }
        Some(v @ Value::Object(_)) => {
            validate_advanced_extra(v)?;
            Ok(v.to_string())
        }
        Some(_) => Err("高级配置必须是 JSON 对象".into()),
    }
}

fn parse_share_address_mode(req: &Value, existing: Option<&str>) -> Result<String, String> {
    let mode = match req.get("shareAddressMode") {
        Some(v) => v.as_str().unwrap_or("").trim().to_ascii_lowercase(),
        None => existing.unwrap_or("auto").trim().to_ascii_lowercase(),
    };
    let mode = if mode.is_empty() { "auto".to_string() } else { mode };
    if !matches!(mode.as_str(), "auto" | "ipv4" | "ipv6" | "custom") {
        return Err(format!("分享地址模式无效: {mode}（auto/ipv4/ipv6/custom）"));
    }
    if mode == "custom" && str_field(req, &["shareHost"]).trim().is_empty() {
        // On update the stored share host may already be set; the
        // caller passes the effective host via req when it matters.
        // Only reject when the payload explicitly carries an empty host.
        if req.get("shareHost").is_some() {
            return Err("自定义分享地址模式需要填写分享地址".into());
        }
    }
    Ok(mode)
}

fn security_str<'a>(security: &'a Value, key: &str) -> &'a str {
    security
        .get(key)
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
}

/// Mask ACME DNS credentials in an inbound-list security object:
/// the list response carries only `acmeDnsSet` (whether the
/// credentials the configured provider needs are stored), never
/// the key/secret themselves. The edit form loads empty fields
/// and an empty submit means "keep stored" (see
/// `preserve_and_validate_acme`).
fn mask_acme_credentials(security: &mut Value) {
    let Some(obj) = security.as_object_mut() else {
        return;
    };
    let provider = obj
        .get("acmeDns")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let has_key = obj
        .get("acmeDnsKey")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    let has_secret = obj
        .get("acmeDnsSecret")
        .and_then(|v| v.as_str())
        .is_some_and(|s| !s.trim().is_empty());
    obj.remove("acmeDnsKey");
    obj.remove("acmeDnsSecret");
    // Never expose stored self-signed private key material in list responses;
    // clients only need `certFingerprint` (already present in `security`).
    obj.remove("selfKeyPem");
    obj.remove("selfCertPem");
    let set = match provider.as_str() {
        "cloudflare" => has_key,
        "alidns" => has_key && has_secret,
        _ => has_key || has_secret,
    };
    obj.insert("acmeDnsSet".into(), json!(set));
}

/// Preserve stored ACME DNS credentials across an edit and reject
/// ACME shapes that would silently downgrade at render time.
///
/// Edit口径 (mirrors the form): the list masks credentials, so an
/// edit submits empty/missing `acmeDnsKey`/`acmeDnsSecret` to keep
/// the stored ones. Backfill happens only when the provider is
/// unchanged (or omitted, meaning keep provider too); an explicit
/// empty `acmeDns` switches to HTTP-01 and clears stored
/// credentials; switching provider requires fresh credentials.
/// Without this, any edit that did not retype the token silently
/// dropped DNS-01 to HTTP-01 (render omits `dns01_challenge`
/// when the key is empty).
///
/// Validation口径: `certMode=acme` requires TLS + sing-box + a
/// domain SNI, and a named DNS provider requires its credentials.
/// Anything else is an error here instead of a saved inbound that
/// renders without TLS / without DNS-01 or fails only at sync.
fn preserve_and_validate_acme(
    security: &mut Value,
    existing: Option<&Value>,
    kernel_type: &str,
) -> Result<(), String> {
    if !security.is_object() {
        return Ok(());
    }
    // Read everything needed as owned values before mutating.
    let cert_mode = security_str(security, "certMode").to_ascii_lowercase();
    let sec_type = security_str(security, "type").to_ascii_lowercase();
    let sni = {
        let direct = security_str(security, "sni");
        if !direct.is_empty() {
            direct.to_string()
        } else {
            security_str(security, "serverName").to_string()
        }
    };
    // `acmeDns` absent = keep provider; present-but-empty (or
    // "http") = explicit HTTP-01, clearing stored credentials.
    let provider_field: Option<String> = security
        .get("acmeDns")
        .map(|v| v.as_str().unwrap_or("").trim().to_ascii_lowercase());
    let mut key = security_str(security, "acmeDnsKey").to_string();
    let mut secret = security_str(security, "acmeDnsSecret").to_string();
    let cur_provider = existing
        .map(|e| security_str(e, "acmeDns").to_ascii_lowercase())
        .unwrap_or_default();

    let obj = security.as_object_mut().expect("checked object above");
    // The mask marker is a list-response field, never stored.
    obj.remove("acmeDnsSet");
    if !matches!(cert_mode.as_str(), "" | "self" | "file" | "acme") {
        return Err(format!("certMode 无效: {cert_mode}（self/file/acme）"));
    }
    if cert_mode != "acme" {
        // Leaving ACME (or never using it) must not retain DNS
        // credentials in the stored security blob.
        obj.remove("acmeDnsKey");
        obj.remove("acmeDnsSecret");
        return Ok(());
    }
    if sec_type != "tls" {
        return Err("ACME 自动证书需要 security type 为 tls，否则将无 TLS 下发".into());
    }
    let ktype = kernel_type.trim().to_ascii_lowercase();
    if !ktype.is_empty() && ktype != "singbox" {
        return Err(
            "ACME 自动证书目前仅支持 sing-box 内核（证书在 agent 所在机器上由 sing-box 申请）"
                .into(),
        );
    }
    if sni.is_empty() || sni.parse::<std::net::IpAddr>().is_ok() {
        return Err("ACME 需要填写解析到本节点的域名（SNI），不能是 IP 或空".into());
    }

    let provider = provider_field.unwrap_or_else(|| cur_provider.clone());
    let provider = if provider == "http" {
        String::new()
    } else {
        provider
    };
    if !matches!(provider.as_str(), "" | "cloudflare" | "alidns") {
        return Err(format!(
            "ACME DNS 提供商无效: {provider}（cloudflare/alidns，留空为 HTTP 验证）"
        ));
    }
    if provider.is_empty() {
        obj.remove("acmeDns");
        obj.remove("acmeDnsKey");
        obj.remove("acmeDnsSecret");
        return Ok(());
    }
    obj.insert("acmeDns".into(), json!(provider));
    // Backfill empty credentials from the stored ones only for
    // the same provider; a provider switch must not carry the
    // old provider's token into the new provider's fields.
    if provider == cur_provider {
        if let Some(cur) = existing {
            if key.is_empty() {
                key = security_str(cur, "acmeDnsKey").to_string();
                if !key.is_empty() {
                    obj.insert("acmeDnsKey".into(), json!(key));
                }
            }
            if secret.is_empty() {
                secret = security_str(cur, "acmeDnsSecret").to_string();
                if !secret.is_empty() {
                    obj.insert("acmeDnsSecret".into(), json!(secret));
                }
            }
        }
    }
    match provider.as_str() {
        "cloudflare" if key.is_empty() => {
            Err("ACME Cloudflare DNS 验证需要填写 API Token（留空将降级为 HTTP 验证，已拒绝保存）".into())
        }
        "alidns" if key.is_empty() || secret.is_empty() => {
            Err("ACME 阿里云 DNS 验证需要填写 AccessKey ID 和 Secret（留空将降级为 HTTP 验证，已拒绝保存）".into())
        }
        _ => Ok(()),
    }
}


/// Domain to DNS-check for an ACME inbound, or `None` when the
/// save-time precheck does not apply: non-ACME cert mode, empty/IP
/// SNI (rejected by `preserve_and_validate_acme` already), or a
/// wildcard SNI — a wildcard cert is issued over DNS-01 and the
/// base domain's A/AAAA says nothing about the subdomains clients
/// dial, so checking it would only produce noise.
fn acme_dns_check_domain(security: &Value) -> Option<String> {
    // Same aliases the render layer honors (`cert-mode`, the
    // share.rs SNI_SCALAR_KEYS / SERVER_NAMES_KEYS tables): an
    // aliased ACME shape must not slip past the precheck while
    // still rendering an ACME config.
    let cert_mode = {
        let direct = security_str(security, "certMode");
        if !direct.is_empty() {
            direct
        } else {
            security_str(security, "cert-mode")
        }
    };
    if cert_mode.to_ascii_lowercase() != "acme" {
        return None;
    }
    let sni_owned;
    let sni = {
        let mut found = "";
        for key in SNI_SCALAR_KEYS {
            let value = security_str(security, key);
            if !value.is_empty() {
                found = value;
                break;
            }
        }
        if !found.is_empty() {
            found
        } else {
            sni_owned = SERVER_NAMES_KEYS
                .iter()
                .find_map(|key| match security.get(key) {
                    Some(Value::Array(list)) => list
                        .iter()
                        .filter_map(|v| v.as_str())
                        .map(str::trim)
                        .find(|v| !v.is_empty())
                        .map(str::to_string),
                    Some(Value::String(text)) => text
                        .split(',')
                        .map(str::trim)
                        .find(|v| !v.is_empty())
                        .map(str::to_string),
                    _ => None,
                })
                .unwrap_or_default();
            &sni_owned
        }
    };
    let domain = sni.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty()
        || domain.starts_with("*.")
        || domain.parse::<std::net::IpAddr>().is_ok()
    {
        return None;
    }
    Some(domain)
}

fn normalize_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(v6)),
        other => other,
    }
}

/// One declared node address: a plain IP or a CIDR range
/// (`extra_ips` is free-form admin text and may carry CIDRs).
#[derive(Debug, Clone, Copy)]
struct DeclaredAddr {
    ip: std::net::IpAddr,
    prefix: Option<u32>,
}

impl DeclaredAddr {
    fn contains(&self, candidate: std::net::IpAddr) -> bool {
        let candidate = normalize_ip(candidate);
        match (self.ip, candidate) {
            (std::net::IpAddr::V4(net), std::net::IpAddr::V4(ip)) => {
                let prefix = self.prefix.unwrap_or(32);
                if prefix > 32 {
                    return false;
                }
                let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (std::net::IpAddr::V6(net), std::net::IpAddr::V6(ip)) => {
                let prefix = self.prefix.unwrap_or(128);
                if prefix > 128 {
                    return false;
                }
                let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

/// Parse the node's declared address fields (`server_ip`,
/// `server_ip_v4`, `server_ip_v6`, `extra_ips`): tokens split on
/// commas/semicolons/whitespace, brackets tolerated, plain IPs and
/// CIDRs kept, anything else (hostnames, junk) ignored.
fn parse_declared_addrs(fields: &[String]) -> Vec<DeclaredAddr> {
    let mut out: Vec<DeclaredAddr> = Vec::new();
    for field in fields {
        for tok in field.split([',', ';', '\n', ' ', '\t']) {
            let tok = tok.trim().trim_start_matches('[').trim_end_matches(']');
            if tok.is_empty() {
                continue;
            }
            let parsed = match tok.split_once('/') {
                Some((net, prefix)) => match (
                    net.trim().parse::<std::net::IpAddr>(),
                    prefix.trim().parse::<u32>(),
                ) {
                    (Ok(ip), Ok(prefix)) => Some(DeclaredAddr {
                        ip: normalize_ip(ip),
                        prefix: Some(prefix),
                    }),
                    _ => None,
                },
                None => tok.parse::<std::net::IpAddr>().ok().map(|ip| DeclaredAddr {
                    ip: normalize_ip(ip),
                    prefix: None,
                }),
            };
            if let Some(addr) = parsed {
                if !out.iter().any(|a| a.ip == addr.ip && a.prefix == addr.prefix) {
                    out.push(addr);
                }
            }
        }
    }
    out
}

fn fmt_ip_list(ips: &[std::net::IpAddr]) -> String {
    if ips.is_empty() {
        return "无".into();
    }
    let mut seen: Vec<String> = Vec::new();
    for ip in ips {
        let text = normalize_ip(*ip).to_string();
        if !seen.contains(&text) {
            seen.push(text);
        }
    }
    seen.join(", ")
}

/// Pure save-time ACME DNS verdict. Returns a warning when the
/// domain does not resolve, or when either address family that
/// exists in DNS has no answer belonging to the node — Let's
/// Encrypt prefers IPv6 for HTTP-01, so a correct A with a wrong
/// AAAA (or a node with no IPv6 at all) still fails issuance and
/// client connects. Never a hard error: relay-entry / CDN / NAT
/// topologies legitimately point the SNI elsewhere, so the save
/// proceeds and the operator decides.
fn acme_dns_warning(
    domain: &str,
    resolved: &[std::net::IpAddr],
    declared_fields: &[String],
    resolution_error: Option<&str>,
) -> Option<String> {
    let declared = parse_declared_addrs(declared_fields);
    let node_text = if declared.is_empty() {
        "未登记（服务器设置里没有可识别的 IP）".to_string()
    } else {
        declared
            .iter()
            .map(|a| match a.prefix {
                Some(prefix) => format!("{}/{prefix}", a.ip),
                None => a.ip.to_string(),
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let suffix = "请检查域名解析是否指向本节点；中转入口/CDN/NAT 等特殊拓扑下解析不指向落地节点属正常，可忽略本提示";
    if let Some(err) = resolution_error {
        return Some(format!(
            "域名 {domain} 解析失败（{err}），ACME 签发与客户端连接可能失败。节点 IP：{node_text}。{suffix}"
        ));
    }
    if resolved.is_empty() {
        return Some(format!(
            "域名 {domain} 没有 A/AAAA 记录，ACME 签发与客户端连接将失败。节点 IP：{node_text}。{suffix}"
        ));
    }
    let mut problems: Vec<String> = Vec::new();
    for (family, is_v4) in [("A", true), ("AAAA", false)] {
        let answers: Vec<std::net::IpAddr> = resolved
            .iter()
            .copied()
            .map(normalize_ip)
            .filter(|ip| ip.is_ipv4() == is_v4)
            .collect();
        if answers.is_empty() {
            continue;
        }
        let matched = answers
            .iter()
            .any(|ip| declared.iter().any(|d| d.contains(*ip)));
        if !matched {
            problems.push(format!(
                "{family} 记录 {} 与节点 IP 不匹配",
                fmt_ip_list(&answers)
            ));
        }
    }
    if problems.is_empty() {
        return None;
    }
    Some(format!(
        "域名 {domain} 的{}。解析结果：{}；节点 IP：{node_text}。ACME 签发（尤其 HTTP-01）与客户端连接可能失败，{suffix}",
        problems.join("；"),
        fmt_ip_list(resolved),
    ))
}

/// Save-time ACME DNS precheck: resolve the SNI (DNS only, never
/// connects to the target) with a hard timeout so a dead resolver
/// cannot stall the save, and compare against the node's declared
/// IPs. `None` when the precheck does not apply or DNS lines up.
async fn acme_dns_precheck_warning(
    state: &AppState,
    node_id: i64,
    kernel_id: i64,
    security: &Value,
) -> Option<String> {
    if kernel_id <= 0 || node_id <= 0 {
        return None;
    }
    let domain = acme_dns_check_domain(security)?;
    let declared_fields: Vec<String> = {
        let conn = state.db.get().ok()?;
        conn.query_row(
            "SELECT COALESCE(server_ip, ''), COALESCE(server_ip_v4, ''), COALESCE(server_ip_v6, ''), COALESCE(extra_ips, '') FROM node WHERE id = ?1",
            params![node_id],
            |r| {
                Ok(vec![
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ])
            },
        )
        .optional()
        .ok()
        .flatten()
        .unwrap_or_default()
    };
    // lookup_host runs getaddrinfo on the blocking pool; bound it
    // so saving an inbound never waits on a broken resolver.
    let resolved = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((domain.as_str(), 443u16)),
    )
    .await;
    match resolved {
        Ok(Ok(addrs)) => {
            let ips: Vec<std::net::IpAddr> = addrs.map(|a| a.ip()).collect();
            acme_dns_warning(&domain, &ips, &declared_fields, None)
        }
        Ok(Err(e)) => acme_dns_warning(
            &domain,
            &[],
            &declared_fields,
            Some(&format!("DNS 查询出错: {e}")),
        ),
        Err(_) => acme_dns_warning(
            &domain,
            &[],
            &declared_fields,
            Some("DNS 查询超时（3 秒）"),
        ),
    }
}

/// Kernel type for validation: payload first, then the kernel row.
fn resolve_kernel_type(
    conn: &rusqlite::Connection,
    kernel_id: i64,
    payload_type: &str,
) -> String {
    // The stored kernel row is authoritative: a payload-supplied
    // kernelType must never select a different whitelist than the
    // kernel the inbound will actually be rendered/synced for.
    if kernel_id > 0 {
        let stored: Option<String> = conn
            .query_row(
                "SELECT kernel_type FROM node_kernel WHERE id = ?1",
                params![kernel_id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten();
        if let Some(stored) = stored {
            let stored = stored.trim().to_ascii_lowercase();
            if !stored.is_empty() {
                return stored;
            }
        }
        return String::new();
    }
    payload_type.trim().to_ascii_lowercase()
}

/// Keys the inbound form models in settings/security/transport (plus
/// stored aliases). Mirrors MODELED_*_KEYS in the frontend presets:
/// on update, a modeled key absent from the payload was cleared by
/// the user and must not be resurrected from the stored object,
/// while every unmodeled stored key (fallbacks, imported client
/// knobs, ...) is preserved so an edit never silently deletes it.
/// An explicit `null` or `[]` in the payload clears even an
/// unmodeled key. Derived keys are never preserved: the backend
/// re-derives or dedicatedly preserves them, and a stale copy would
/// mismatch a changed private key / provider.
const MODELED_SETTINGS_KEYS: &[&str] = &[
    "uuid", "flow", "password", "method", "ssSubscriptionUsers",
    "snellVersion", "snellMode", "masquerade", "obfsPassword", "obfsType",
    "obfsMinPacketSize", "obfsMaxPacketSize", "geckoMinPacketSize",
    "geckoMaxPacketSize", "portHopping", "username",
    "alterId", "cipher", "decryption", "encryption", "packetEncoding",
    "supportX25519Mlkem768", "udp", "udpOverTcp", "udpOverTcpVersion",
    "multiplex", "tcpFastOpen", "privateKey", "peerPrivateKey",
    "peerAddress", "mtu", "mieruMultiplexing", "mieruHandshakeMode",
    "paddingScheme", "idleSessionCheckInterval", "idleSessionTimeout",
    "minIdleSession", "quic", "congestionControl", "extraHeaders",
    "insecureConcurrency", "reuse", "userkey",
    "globalPadding", "authenticatedLength",
    "up", "down", "ignoreClientBandwidth", "bbrProfile", "hopInterval",
    "authTimeout", "zeroRtt", "heartbeat", "heartbeat-interval",
    "heartbeat_interval", "udpOverStream",
    "portRange", "trafficPattern", "dnsStrategy", "listen",
    "preSharedKey", "address", "obfsHost", "udpRelayMode", "disableSni",
    "reserved", "keepalive", "dns", "allowedIps",
    "aid", "security", "obfs", "obfs_type", "gecko_min_packet_size",
    "gecko_max_packet_size", "minPacketSize", "maxPacketSize",
    "congestion", "congestion_control", "extra_headers",
    "insecure_concurrency", "udp-over-tcp", "udp_over_tcp",
    "userKey", "global_padding", "authenticated_length",
    "ignore_client_bandwidth", "bbr_profile", "hop_interval",
    "auth_timeout", "zero_rtt", "reduceRtt", "reduce-rtt",
    "udp_over_stream", "port-range", "traffic-pattern",
    "dns_strategy", "dns-strategy", "presharedKey", "pre_shared_key",
    "persistentKeepalive", "persistent-keepalive", "allowed_ips",
    "allowedIPs", "localAddress", "addresses", "obfsMode", "obfs-mode",
    "obfs-host", "udp_relay_mode", "disable-sni", "disable_sni",
    "packet-encoding", "packet_encoding", "support-x25519mlkem768",
    "tcp-fast-open", "tfo",
    // Stored aliases the render/import paths still read: clearing
    // the modeled field in the form must clear these too, or the
    // alias resurrects the cleared value on the next render.
    "obfs-password", "obfs_password", "obfs-type",
    "obfs_min_packet_size", "obfs_max_packet_size",
    "ports", "mport", "global-padding", "authenticated-length",
    "hop-interval", "auth-timeout", "zeroRttHandshake",
    "zero_rtt_handshake", "zero-rtt", "udp-over-stream",
    "padding_scheme", "version", "dualStack", "dual_stack", "dual-stack",
    "listenIPAddress",
    "peerPreSharedKey", "persistentKeepaliveInterval", "dnsServers",
    "upMbps", "up_mbps", "up-mbps", "downMbps", "down_mbps",
    "down-mbps", "multiplexOpts", "multiplex-opts", "multiplex_opts",
    "smux", "psk", "port-hopping", "port_hopping",
    "idle_session_check_interval", "idle-session-check-interval",
    "idle_session_timeout", "idle-session-timeout",
    "min_idle_session", "min-idle-session", "alter_id", "alter-id",
    // Frontend alias spellings (presets.ts *_ALIAS_KEYS): the form
    // loads these into the canonical field, so a cleared field
    // must strip the alias too or it resurrects on render.
    "allowed-ips", "allowedips", "bbr-profile", "congestion-control",
    // Congestion aliases render now reads (mihomo
    // congestion-controller, sing-box quic_congestion_control):
    // clearing the form field must strip these too.
    "congestion-controller", "congestion_controller",
    "congestionController",
    "quicCongestionControl", "quic_congestion_control",
    "quic-congestion-control",
    "dns-server", "dns-servers", "dnsServer", "dns_servers", "extra-headers",
    "gecko-max-packet-size", "gecko-min-packet-size", "handshake-mode",
    "handshakeMode", "ignore-client-bandwidth", "insecure-concurrency",
    "max-packet-size", "max_packet_size", "mieru-handshake-mode",
    "mieru-multiplexing", "mieru_handshake_mode", "mieru_multiplexing",
    "min-packet-size", "min_packet_size", "mode", "multiplexing",
    "obfs-max-packet-size", "obfs-min-packet-size", "peer-address",
    "peer-private-key", "peer_address", "persistent-keepalive-interval",
    "persistent_keepalive_interval", "pre-shared-key", "preshared-key",
    "presharedkey", "peer-pre-shared-key", "private-key", "snell-mode", "snell_mode",
    "ss-subscription-users", "ss_subscription_users",
    "supportX25519MLKEM768", "support_x25519_mlkem768", "tcp_fast_open",
    // Type-specific obfs passwords + bandwidth unit aliases the
    // render/subscription layers read: clearing the modeled
    // field must strip these or they resurrect on render.
    "geckoPassword", "gecko-password", "gecko_password",
    "salamanderPassword", "salamander-password", "salamander_password",
    "uploadBandwidth", "upload-bandwidth", "upload_bandwidth",
    "downloadBandwidth", "download-bandwidth", "download_bandwidth",
    "traffic_pattern", "udp-over-tcp-version", "udp-relay-mode",
    "udp_over_tcp_version", "user", "user-key", "user_key",
];
const DERIVED_SETTINGS_KEYS: &[&str] = &["publicKey", "peerPublicKey"];
const MODELED_SECURITY_KEYS: &[&str] = &[
    "type", "sni", "alpn", "fingerprint", "certFingerprint", "certMode",
    "certFile", "keyFile", "realityDest", "realityPrivateKey",
    "realityShortIds", "realityMinClientVer", "realityXver",
    "shadowTlsPassword", "shadowTlsVersion", "shadowTlsHandshakeHost",
    "shadowTlsHandshakePort", "shadowTlsFingerprint",
    "shadowTlsStrictMode", "shadowTlsWildcardSni",
    "shadowTlsHandshakeForServerName", "acmeEmail",
    "acmeDns", "acmeDnsKey", "acmeDnsSecret", "serverName", "pinSHA256",
    "shortIds",
    // Stored aliases of the modeled security fields above.
    "dest", "privateKey", "minClientVer", "certPath", "keyPath",
    "serverNames", "realityShortId", "shortId",
    // Frontend alias spellings (presets.ts *_ALIAS_KEYS): the form
    // loads these into the canonical field, so a cleared field
    // must strip the alias too or it resurrects on render.
    "cert-fingerprint", "cert-mode", "certificateFingerprint",
    "client-fingerprint", "clientFingerprint", "fp", "password", "pcs",
    "servername", "shadow-tls-fingerprint", "shadow-tls-handshake-host",
    "shadow-tls-handshake-port", "shadow-tls-version", "shadow_tls_version",
    "shadow_tls_password", "shadow-tls-password", "tlsHost", "version",
    "shadow_tls_handshake_host", "shadow_tls_handshake_port",
    "shadow_tls_fingerprint",
    "shadow-tls-strict-mode", "shadow_tls_strict_mode", "strictMode",
    "strict_mode", "shadow-tls-wildcard-sni", "shadow_tls_wildcard_sni",
    "wildcardSni", "wildcard_sni",
    "shadow-tls-handshake-for-server-name",
    "shadow_tls_handshake_for_server_name", "handshakeForServerName",
    "handshake_for_server_name",
    // Skip-verify flag aliases (form models `insecure`).
    "insecure", "allowInsecure", "allow-insecure", "skipCertVerify",
    "skip-cert-verify",
    "xver",
    // Whole-certificate pin aliases (share.rs
    // CERT_FINGERPRINT_KEYS, all 12 spellings) and SPKI pin
    // aliases (CERT_PUBLIC_KEY_FINGERPRINT_KEYS): an alias the
    // modeled table missed survived an edit that cleared or
    // replaced the canonical pin, resurrecting the old pin or
    // conflicting with the new one at validation. The test
    // below pins this table against the share.rs tables so
    // the sets cannot drift again. `merged_security`
    // normalizes both groups to their canonical key.
    "cert_fingerprint", "certificate-fingerprint",
    "server-cert-fingerprint", "serverCertFingerprint",
    "tls-cert-sha256", "pin-sha256", "certificate_sha256",
    "certPublicKeyFingerprint", "cert-public-key-fingerprint",
    "cert_public_key_fingerprint", "certificatePublicKeyFingerprint",
    "certificate-public-key-sha256", "tls-pubkey-sha256",
    "certificate_public_key_sha256",
    // SNI / serverNames aliases share.rs reads
    // (SNI_SCALAR_KEYS / SERVER_NAMES_KEYS).
    "server-name", "tls-host", "server-names", "server_names",
    // ShadowTLS password / handshake-host aliases share.rs
    // reads (SHADOWTLS_PASSWORD_KEYS / SHADOWTLS_HOST_KEYS).
    "shadowTlsPass", "shadow-tls-pass", "shadowTlsSni",
    "shadow-tls-sni", "handshakeHost", "handshake-host",
];
const DERIVED_SECURITY_KEYS: &[&str] = &["realityPublicKey", "publicKey", "acmeDnsSet"];
const MODELED_TRANSPORT_KEYS: &[&str] = &[
    "type", "path", "host", "headers", "maxEarlyData", "serviceName",
    "authority", "multiMode", "mode",
    "max_early_data", "max-early-data", "multi_mode",
    "grpcAuthority", "multi-mode",
    // Frontend alias spellings (presets.ts *_ALIAS_KEYS): the form
    // loads these into the canonical field, so a cleared field
    // must strip the alias too or it resurrects on render.
    "grpc-service-name", "service-name", "service_name", "ws-path", "wsHost",
    "ws_path", "ws-host", "ws_host", "grpc-authority",
    "grpc_authority", "multimode",
];

fn merge_preserved_object(
    cur: &Value,
    new: Value,
    modeled: &[&str],
    derived: &[&str],
) -> Value {
    let Some(new_obj) = new.as_object() else {
        return new;
    };
    let mut out = serde_json::Map::new();
    if let Some(cur_obj) = cur.as_object() {
        for (k, v) in cur_obj {
            if modeled.contains(&k.as_str()) || derived.contains(&k.as_str()) {
                continue;
            }
            if v.is_null() {
                continue;
            }
            out.insert(k.clone(), v.clone());
        }
    }
    for (k, v) in new_obj {
        // Explicit clear marker for modeled and unmodeled keys alike.
        // Empty string is kept: it carries meaning for some fields
        // (acmeDns "" = HTTP validation, password "" = regenerate).
        if v.is_null() || v.as_array().is_some_and(|a| a.is_empty()) {
            out.remove(k);
            continue;
        }
        out.insert(k.clone(), v.clone());
    }
    Value::Object(out)
}

/// Drop explicit-clear markers (`null` / `[]`) on create, where there
/// is nothing stored to clear.
fn strip_clear_markers(mut v: Value) -> Value {
    if let Some(obj) = v.as_object_mut() {
        obj.retain(|_, val| {
            !val.is_null() && !val.as_array().is_some_and(|a| a.is_empty())
        });
    }
    v
}

/// Saved-inbound response. A failed kernel sync (render error,
/// agent apply failure — e.g. sing-box refusing an ACME config)
/// must not read as plain success: the row is saved, so this is
/// code 0 with a warning `msg` (the form toasts non-default msg)
/// plus `syncError`, instead of silently keeping the old running
/// config while the UI claims 已下发.
/// Code-0 response with a warning `msg` (the form toasts
/// non-default msg) for partial/warning outcomes that are not
/// kernel-delivery failures.
fn ok_with_warning(mut data: Value, warning: Option<String>) -> ApiResult {
    match warning {
        None => ok(data),
        Some(w) => {
            if let Some(obj) = data.as_object_mut() {
                obj.insert("warning".into(), json!(w));
            }
            Json(flyx_common::api::ApiResponse {
                code: 0,
                msg: w,
                ts: Utc::now().timestamp_millis(),
                data: Some(data),
            })
        }
    }
}

fn ok_saved(id: i64, sync_error: Option<String>) -> ApiResult {
    ok_with_sync_error(json!({ "id": id }), sync_error)
}

/// Saved-inbound response carrying both delivery failure and the
/// ACME DNS precheck warning: neither may swallow the other, and
/// the form toasts the non-default `msg` either way.
fn ok_saved_with_dns_warning(
    id: i64,
    sync_error: Option<String>,
    dns_warning: Option<String>,
) -> ApiResult {
    match (sync_error, dns_warning) {
        (None, None) => ok(json!({ "id": id })),
        (Some(e), None) => ok_with_sync_error(json!({ "id": id }), Some(e)),
        (None, Some(w)) => Json(flyx_common::api::ApiResponse {
            code: 0,
            msg: format!("已保存。ACME DNS 预检警告：{w}"),
            ts: Utc::now().timestamp_millis(),
            data: Some(json!({ "id": id, "warning": w })),
        }),
        (Some(e), Some(w)) => {
            let msg = format!(
                "已保存，但下发到节点失败（节点仍运行旧配置）: {e}；ACME DNS 预检警告：{w}"
            );
            Json(flyx_common::api::ApiResponse {
                code: 0,
                msg,
                ts: Utc::now().timestamp_millis(),
                data: Some(json!({ "id": id, "syncError": e, "warning": w })),
            })
        }
    }
}

/// Code-0 response whose payload is saved but whose kernel
/// delivery failed: warning `msg` plus `syncError` in the data,
/// so no caller can read it as plain success.
fn ok_with_sync_error(mut data: Value, sync_error: Option<String>) -> ApiResult {
    match sync_error {
        None => ok(data),
        Some(e) => {
            let msg = format!("已保存，但下发到节点失败（节点仍运行旧配置）: {e}");
            if let Some(obj) = data.as_object_mut() {
                obj.insert("syncError".into(), json!(e));
            }
            Json(flyx_common::api::ApiResponse {
                code: 0,
                msg,
                ts: Utc::now().timestamp_millis(),
                data: Some(data),
            })
        }
    }
}

/// Sync one kernel and report the outcome honestly: an
/// offline node is a sync error, not a silent skip — the row
/// is saved but the node keeps running the old config until
/// it reconnects and something re-syncs it. `kernel_id <= 0`
/// (external/manual rows) has nothing to sync.
async fn sync_kernel_reporting(
    state: &AppState,
    kernel_id: i64,
    node_id: i64,
) -> Option<String> {
    if kernel_id <= 0 {
        return None;
    }
    if !state.ws.is_node_online(node_id).await {
        return Some(format!(
            "节点 {node_id} 离线，配置未下发（节点仍运行旧配置，上线后需重新同步）"
        ));
    }
    match sync_node_kernel(state, kernel_id).await {
        Ok(()) => sync_node_port_mux(state, node_id)
            .await
            .err()
            .map(|e| format!("内核已同步，但端口复用同步失败: {e}")),
        Err(e) => Some(e.to_string()),
    }
}

/// Fold a primary sync error and chain-referencer errors into
/// the single `syncError` the save responses carry.
fn merge_sync_errors(primary: Option<String>, others: Vec<String>) -> Option<String> {
    let mut all: Vec<String> = primary.into_iter().collect();
    all.extend(others);
    if all.is_empty() {
        None
    } else {
        Some(all.join("; "))
    }
}

/// Save-time same-node port overlap check: the candidate's main
/// port, port-hopping ranges (settings, transport and
/// `extra.hopFrom/hopTo`) and Mieru portRange against every
/// other local inbound on the node (main/mux ports and ranges,
/// their `extra` included) — the same occupancy the stock
/// precheck uses. Enabled-vs-enabled and network-aware (TCP/UDP
/// claims on one number coexist; mux-backed inbounds share the
/// public mux port) — see render::check_port_overlap.
#[allow(clippy::too_many_arguments)]
fn validate_port_overlap(
    conn: &rusqlite::Connection,
    node_id: i64,
    candidate_id: i64,
    name: &str,
    protocol: &str,
    port: i64,
    mux_port: i64,
    transport: &Value,
    settings: &Value,
    extra: &Value,
    enabled: bool,
) -> Result<(), String> {
    if node_id <= 0 {
        return Ok(());
    }
    // Mieru range must contain the main port (clients dial
    // inside the range; share links carry the main port).
    if protocol.trim().eq_ignore_ascii_case("mieru") {
        if let Some(range) = settings
            .get("portRange")
            .or_else(|| settings.get("port-range"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            let mut parts = range.split(['-', ':']);
            if let (Some(a), Some(b)) = (parts.next(), parts.next()) {
                if let (Ok(from), Ok(to)) =
                    (a.trim().parse::<i64>(), b.trim().parse::<i64>())
                {
                    if port < from || port > to {
                        return Err(format!(
                            "Mieru portRange {from}-{to} 必须包含入站端口 {port}，请调整端口或范围"
                        ));
                    }
                }
            }
        }
    }
    let candidate_occ =
        inbound_port_occupancy(protocol, port, mux_port, transport, settings, extra)?;
    let mut stmt = conn
        .prepare(
            "SELECT id, name, protocol, port, mux_port, transport, settings, enabled, extra
             FROM node_inbound
             WHERE node_id = ?1 AND source_id = 0 AND COALESCE(external, 0) = 0
               AND id != ?2",
        )
        .map_err(|e| format!("端口冲突检查失败: {e}"))?;
    let rows = stmt
        .query_map(params![node_id, candidate_id], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, String>(6)?,
                r.get::<_, i32>(7)?,
                r.get::<_, String>(8)?,
            ))
        })
        .map_err(|e| format!("端口冲突检查失败: {e}"))?;
    let mut others = Vec::new();
    for row in rows {
        let (id, other_name, other_proto, other_port, other_mux, transport_s, settings_s, other_enabled, extra_s) =
            row.map_err(|e| format!("端口冲突检查失败: {e}"))?;
        let other_transport: Value =
            serde_json::from_str(&transport_s).unwrap_or_else(|_| json!({}));
        let other_settings: Value =
            serde_json::from_str(&settings_s).unwrap_or_else(|_| json!({}));
        // Keep a string-encoded extra as a Value::String:
        // occupancy's normalize_extra unwraps it, as render does.
        let other_extra: Value =
            serde_json::from_str(&extra_s).unwrap_or_else(|_| json!({}));
        let occ = inbound_port_occupancy(
            &other_proto,
            other_port,
            other_mux,
            &other_transport,
            &other_settings,
            &other_extra,
        )
        .map_err(|e| format!("同节点入站 {id}（{other_name}）{e}"))?;
        others.push((id, other_name, other_enabled != 0, other_mux, occ));
    }
    check_port_overlap(
        (candidate_id, name, enabled, mux_port, &candidate_occ),
        &others,
    )
}

/// A present numeric request field must actually be an integer
/// (number or numeric string): `i64_field` alone folds garbage
/// (`"abc"`, `443.9`, `true`) to the default, which for `port`
/// silently auto-allocates/keeps a different port than asked.
fn validate_int_field(req: &Value, key: &str) -> Result<(), String> {
    match req.get(key) {
        None | Some(Value::Null) => Ok(()),
        Some(Value::Number(n)) => {
            if n.as_i64().is_some()
                || n.as_f64().is_some_and(|f| f.is_finite() && f.fract() == 0.0)
            {
                Ok(())
            } else {
                Err(format!("{key} 必须是整数"))
            }
        }
        Some(Value::String(t)) => {
            let t = t.trim();
            if t.is_empty() || t.parse::<i64>().is_ok() {
                Ok(())
            } else {
                Err(format!("{key} 必须是整数"))
            }
        }
        Some(_) => Err(format!("{key} 必须是整数")),
    }
}

fn is_external_node(state: &AppState, node_id: i64) -> bool {
    state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.query_row(
                "SELECT COALESCE(forward_mode, 'agent') = 'external' FROM node WHERE id = ?1",
                params![node_id],
                |r| r.get::<_, i64>(0),
            )
            .ok()
        })
        .unwrap_or(0)
        != 0
}

/// Save-time listen validation: the column lands verbatim in
/// the kernel config, so a hostname / host:port / garbage value
/// is a kernel start failure the save can name instead (the
/// stock precheck already reports it for stored rows). Empty
/// means the panel default `::`.
fn validate_listen_field(req: &Value) -> Result<(), String> {
    let listen = str_field(req, &["listen"]);
    if listen.is_empty() {
        return Ok(());
    }
    parse_listen_ip(&listen)
        .map(|_| ())
        .map_err(|e| format!("listen {e}"))
}

/// acceptProxyProtocol renders only into Xray streamSettings
/// sockopt; storing it on another kernel — or on Xray
/// WireGuard, which has no streamSettings — would silently do
/// nothing. Reject at save (render/precheck mirror this with
/// the same wording via `accept_proxy_protocol_issue`).
fn validate_accept_proxy_protocol(
    req: &Value,
    kernel_type: &str,
    protocol: &str,
) -> Result<(), String> {
    if bool_field(req, &["acceptProxyProtocol"], false) {
        if let Some(issue) = accept_proxy_protocol_issue(kernel_type, protocol) {
            return Err(issue);
        }
    }
    Ok(())
}

pub async fn inbound_create(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let mut kernel_id = i64_field(&req, &["kernelId"], 0);
    let mut node_id = i64_field(&req, &["nodeId"], 0);
    let kernel_type = str_field(&req, &["kernelType"]).to_ascii_lowercase();
    let name = str_field(&req, &["name"]);
    // Store the canonical lowercase protocol: validation and
    // render lowercase before matching, but subscription/share
    // layers match the stored spelling, so a "VLESS" create
    // must not persist as a row only half the layers recognize.
    let protocol = str_field(&req, &["protocol"]).to_ascii_lowercase();
    for key in ["port", "sharePort", "rateUpMbps", "rateDownMbps"] {
        if let Err(e) = validate_int_field(&req, key) {
            return err_msg(e);
        }
    }
    let mut port = i64_field(&req, &["port"], 0);
    if name.is_empty() || protocol.is_empty() || !(0..=65535).contains(&port) {
        return err_msg("入站名称、协议不能为空，且端口需在 1-65535 之间（留空自动分配）");
    }
    let auto_port = port == 0;
    let mut auto_port_spec = String::new();

    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    if node_id > 0 {
        let is_external: bool = conn
            .query_row(
                "SELECT COALESCE(forward_mode, 'agent') = 'external' FROM node WHERE id = ?1",
                params![node_id],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .ok()
            .flatten()
            .unwrap_or(0)
            != 0;
        if is_external {
            return err_msg("外部入口（无 Agent）不支持创建代理入站");
        }
    }
    if kernel_id <= 0 && node_id > 0 && !kernel_type.is_empty() {
        kernel_id = match conn
            .query_row(
                "SELECT id FROM node_kernel WHERE node_id = ?1 AND kernel_type = ?2 LIMIT 1",
                params![node_id, kernel_type],
                |r| r.get::<_, i64>(0),
            )
            .optional()
        {
            Ok(Some(id)) => id,
            Ok(None) => {
                return err_msg(format!(
                    "服务器 {node_id} 上不存在 {kernel_type} 内核，请先安装内核"
                ));
            }
            Err(e) => return err_code(-2, format!("数据库错误: {e}")),
        };
    }
    // A create naming a kernel/node that does not exist (or a
    // mismatched pair) would insert an orphan inbound that
    // never syncs while reporting success: reject up front.
    if kernel_id > 0 {
        let kernel_node: Option<i64> = match conn
            .query_row(
                "SELECT node_id FROM node_kernel WHERE id = ?1",
                params![kernel_id],
                |r| r.get(0),
            )
            .optional()
        {
            Ok(row) => row,
            Err(e) => return err_code(-2, format!("数据库错误: {e}")),
        };
        let Some(kernel_node) = kernel_node else {
            return err_msg(format!("内核 {kernel_id} 不存在，请重新选择"));
        };
        if node_id > 0 && node_id != kernel_node {
            return err_msg(format!(
                "内核 {kernel_id} 属于服务器 {kernel_node}，与所选服务器 {node_id} 不一致"
            ));
        }
        node_id = kernel_node;
    }
    if node_id > 0 {
        let node_exists: Option<i64> = match conn
            .query_row("SELECT id FROM node WHERE id = ?1", params![node_id], |r| {
                r.get(0)
            })
            .optional()
        {
            Ok(row) => row,
            Err(e) => return err_code(-2, format!("数据库错误: {e}")),
        };
        if node_exists.is_none() {
            return err_msg(format!("服务器 {node_id} 不存在，请重新选择"));
        }
    }
    if kernel_id <= 0 || node_id <= 0 {
        return err_msg("请选择服务器和内核（入站必须归属一个已安装的内核）");
    }

    // Port left empty in the UI: auto-allocate a free port from the
    // node's configured range (avoiding forwards/inbounds/mux/reserved).
    if port == 0 {
        if node_id <= 0 {
            return err_msg("端口留空自动分配需要先选择服务器/内核");
        }
        auto_port_spec = conn
            .query_row("SELECT port FROM node WHERE id = ?1", params![node_id], |r| r.get(0))
            .unwrap_or_else(|_| "1-65535".into());
        match allocate_port(&conn, node_id, &auto_port_spec, 0, None) {
            Ok(p) => port = p as i64,
            Err(e) => return err_msg(e),
        }
    }

    let now = Utc::now().timestamp_millis();
    let mut settings = strip_clear_markers(
        req.get("settings").cloned().unwrap_or_else(|| json!({})),
    );
    let mut security_val = strip_clear_markers(
        req.get("security").cloned().unwrap_or_else(|| json!({})),
    );
    normalize_security_pin_aliases(&mut security_val);
    ensure_inbound_credentials(&protocol, &mut settings, &mut security_val, None);
    drop(conn);
    if let Err(e) = ensure_vless_encryption(&state, node_id, &protocol, &mut settings, None).await {
        return err_msg(e);
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };

    {
        let ktype = resolve_kernel_type(&conn, kernel_id, &kernel_type);
        if let Err(e) = preserve_and_validate_acme(&mut security_val, None, &ktype) {
            return err_msg(e);
        }
    }
    let transport = strip_clear_markers(
        req.get("transport").cloned().unwrap_or_else(|| json!({})),
    )
    .to_string();
    let security = security_val.to_string();
    let extra = match parse_extra_payload(&req, None) {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    let share_address_mode = match parse_share_address_mode(&req, None) {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    {
        let ktype = resolve_kernel_type(&conn, kernel_id, &kernel_type);
        if let Err(e) = validate_accept_proxy_protocol(&req, &ktype, &protocol) {
            return err_msg(e);
        }
        if let Err(e) = validate_listen_field(&req) {
            return err_msg(e);
        }
        let extra_val: Value = serde_json::from_str(&extra).unwrap_or_else(|_| json!({}));
        let transport_val: Value = serde_json::from_str(&transport).unwrap_or_else(|_| json!({}));
        if let Err(e) = validate_inbound_combo_pub(
            &ktype, &protocol, &transport_val, &security_val, &settings, &extra_val,
        ) {
            return err_msg(e);
        }
        if let Err(e) = validate_port_overlap(
            &conn,
            node_id,
            0,
            &name,
            &protocol,
            port,
            0,
            &transport_val,
            &settings,
            &extra_val,
            bool_field(&req, &["enabled"], true),
        ) {
            return err_msg(e);
        }
    }
    // ACME DNS precheck (warning only, never blocks the save):
    // drop the DB connection before the bounded DNS lookup.
    drop(conn);
    let dns_warning = if bool_field(&req, &["enabled"], true) {
        acme_dns_precheck_warning(&state, node_id, kernel_id, &security_val).await
    } else {
        None
    };
    let outbound_id = i64_field(&req, &["outboundId"], 0);
    let split_rules = req
        .get("splitRules")
        .map(|v| v.to_string())
        .unwrap_or_else(|| "[]".into());
    let default_block = if bool_field(&req, &["defaultBlock"], false) { 1 } else { 0 };
    let outbound_ip_strategy = {
        let s = str_field(&req, &["outboundIpStrategy"]);
        if s.is_empty() { "auto".into() } else { s }
    };
    let listen = {
        let l = str_field(&req, &["listen"]);
        if l.is_empty() { "::".into() } else { l }
    };
    let inbound_enabled = bool_field(&req, &["enabled"], true);
    let created_id: Result<i64, ApiResult> = (|| {
        let Ok(mut conn) = state.db.get() else {
            return Err(err_code(-2, "数据库错误"));
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return Err(err_code(-2, "数据库事务开启失败")),
        };
        // For an auto-allocated port, pick again inside the Immediate
        // transaction: the pre-await allocation ran on another pooled
        // connection, so two concurrent creates (including disabled
        // inbounds, where overlap validation is permissive) could both
        // receive the same free port. allocate_port here sees every
        // committed row and the write lock serializes concurrent creates.
        let final_port = if auto_port && !auto_port_spec.is_empty() {
            match allocate_port(&tx, node_id, &auto_port_spec, 0, None) {
                Ok(p) => p as i64,
                Err(e) => return Err(err_msg(e)),
            }
        } else {
            port
        };
        {
            let transport_val: Value = serde_json::from_str(&transport).unwrap_or_else(|_| json!({}));
            let extra_val: Value = serde_json::from_str(&extra).unwrap_or_else(|_| json!({}));
            if let Err(e) = validate_port_overlap(
                &tx,
                node_id,
                0,
                &name,
                &protocol,
                final_port,
                0,
                &transport_val,
                &settings,
                &extra_val,
                inbound_enabled,
            ) {
                return Err(err_msg(e));
            }
        }
        if let Err(e) = tx.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, listen, port, transport, security, settings, extra, share_address_mode, share_host, share_port, remark, relay_only, accept_proxy_protocol, relay_whitelist, whitelist_extra, enabled, created_time, updated_time, rate_up_mbps, rate_down_mbps, tags, outbound_id, split_rules, default_block, outbound_ip_strategy)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)",
            params![
                kernel_id,
                node_id,
                name,
                protocol,
                listen,
                final_port,
                transport,
                security,
                settings.to_string(),
                extra,
                share_address_mode,
                str_field(&req, &["shareHost"]),
                i64_field(&req, &["sharePort"], 0),
                str_field(&req, &["remark"]),
                if bool_field(&req, &["relayOnly"], false) { 1 } else { 0 },
                if bool_field(&req, &["acceptProxyProtocol"], false) { 1 } else { 0 },
                if bool_field(&req, &["relayWhitelist"], false) { 1 } else { 0 },
                str_field(&req, &["whitelistExtra"]),
                if inbound_enabled { 1 } else { 0 },
                now,
                i64_field(&req, &["rateUpMbps"], 0),
                i64_field(&req, &["rateDownMbps"], 0),
                encode_tags_field(&req),
                outbound_id,
                split_rules,
                default_block,
                outbound_ip_strategy,
            ],
        ) {
            return Err(err_code(-2, format!("创建入站失败: {e}")));
        }
        let id = tx.last_insert_rowid();
        if tx.commit().is_err() {
            return Err(err_code(-2, "提交入站创建失败"));
        }
        Ok(id)
    })();
    let id = match created_id {
        Ok(id) => id,
        Err(resp) => return resp,
    };

    let sync_error = sync_kernel_reporting(&state, kernel_id, node_id).await;
    let ref_errors = sync_chain_referencers(&state, id).await;
    ok_saved_with_dns_warning(id, merge_sync_errors(sync_error, ref_errors), dns_warning)
}

/// Transport on update: unmodeled stored keys preserved only when
/// the transport type is unchanged (they describe that transport).
fn merged_transport(req: &Value, cur_transport_s: &str) -> Value {
    let cur: Value = serde_json::from_str(cur_transport_s).unwrap_or_else(|_| json!({}));
    match req.get("transport") {
        Some(v) => {
            // Case/alias-insensitive: a stored "WS"/"websocket"
            // is the same transport as a payload "ws", and its
            // unmodeled keys must survive the edit.
            let canon = |o: &Value| {
                let t = o
                    .get("type")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                match t.as_str() {
                    "raw" => "tcp".to_string(),
                    "websocket" => "ws".to_string(),
                    _ => t,
                }
            };
            let same_type = canon(v) == canon(&cur);
            if same_type {
                merge_preserved_object(&cur, v.clone(), MODELED_TRANSPORT_KEYS, &[])
            } else {
                strip_clear_markers(v.clone())
            }
        }
        None => cur,
    }
}

/// Security on update: unmodeled stored keys preserved only when
/// the security type is unchanged (they describe that security,
/// e.g. Reality dest aliases or ShadowTLS knobs) — the same rule
/// `merged_transport` applies, so switching tls -> reality (or
/// back) cannot resurrect the old type's unmodeled residue.
fn merged_security(req: &Value, cur_security: &Value) -> Value {
    match req.get("security") {
        Some(v) => {
            let type_of = |o: &Value| {
                let t = o
                    .get("type")
                    .and_then(|t| t.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                if t.is_empty() { "none".to_string() } else { t }
            };
            let same_type = type_of(v) == type_of(cur_security);
            let mut out = if same_type {
                merge_preserved_object(
                    cur_security,
                    v.clone(),
                    MODELED_SECURITY_KEYS,
                    DERIVED_SECURITY_KEYS,
                )
            } else {
                strip_clear_markers(v.clone())
            };
            if let Some(map) = out.as_object_mut() {
                // Pin alias groups normalize to the canonical
                // key on edit: a payload alias (or an equal
                // canonical+alias pair) collapses to one
                // canonical entry, an explicit clear removes
                // every spelling, and a conflicting pair stays
                // verbatim for validation to reject — no alias
                // residue survives to resurrect or conflict
                // with the edited value. The whole-certificate
                // pin is a form field, so an absent group is
                // the form clearing it (modeled keys already
                // stripped the stored spellings); the SPKI pin
                // has no form field, so an absent group keeps
                // the stored pin, normalized.
                normalize_pin_group(map, v, CERT_FINGERPRINT_KEYS, "certFingerprint");
                if !normalize_pin_group(
                    map,
                    v,
                    CERT_PUBLIC_KEY_FINGERPRINT_KEYS,
                    "certPublicKeyFingerprint",
                ) && same_type
                {
                    normalize_pin_group(
                        map,
                        cur_security,
                        CERT_PUBLIC_KEY_FINGERPRINT_KEYS,
                        "certPublicKeyFingerprint",
                    );
                }
            }
            out
        }
        None => cur_security.clone(),
    }
}

/// Comparable form of one stored pin value (string or SPKI
/// list): canonical pin hexes, sorted; `None` for an
/// empty/clear value, a marker string for a mistyped value
/// (kept verbatim for validation to reject).
fn pin_value_key(v: &Value) -> Option<String> {
    match v {
        Value::Null => None,
        Value::String(t) => {
            let t = t.trim();
            if t.is_empty() {
                None
            } else {
                Some(
                    canonical_cert_pin_hex(t)
                        .unwrap_or_else(|| t.to_ascii_lowercase()),
                )
            }
        }
        Value::Array(items) => {
            let mut parts: Vec<String> = items
                .iter()
                .filter_map(pin_value_key)
                .collect();
            if parts.is_empty() {
                None
            } else {
                parts.sort();
                parts.dedup();
                Some(parts.join(","))
            }
        }
        other => Some(format!("invalid:{other}")),
    }
}

/// Normalize one pin alias group in `map` from the spellings
/// `source` carries. Returns whether `source` mentioned the
/// group at all (any spelling, clear markers included).
fn normalize_pin_group(
    map: &mut serde_json::Map<String, Value>,
    source: &Value,
    keys: &[&str],
    canonical: &str,
) -> bool {
    let present: Vec<(&str, &Value)> = keys
        .iter()
        .filter_map(|k| source.get(k).map(|v| (*k, v)))
        .collect();
    if present.is_empty() {
        return false;
    }
    for key in keys {
        map.remove(*key);
    }
    let valued: Vec<(&str, &Value, String)> = present
        .iter()
        .filter_map(|(k, v)| pin_value_key(v).map(|key| (*k, *v, key)))
        .collect();
    if valued.is_empty() {
        // Explicit clear: every spelling is gone.
        return true;
    }
    if valued.iter().all(|(_, _, key)| *key == valued[0].2) {
        // One pin under several spellings (or one spelling):
        // keep the canonical spelling's value when present.
        let value = valued
            .iter()
            .find(|(k, _, _)| *k == canonical)
            .map(|(_, v, _)| (*v).clone())
            .unwrap_or_else(|| valued[0].1.clone());
        map.insert(canonical.to_string(), value);
    } else {
        // Conflicting pins: keep every spelling verbatim so
        // save validation rejects the conflict explicitly
        // instead of the merge silently picking a side.
        for (k, v, _) in valued {
            map.insert(k.to_string(), v.clone());
        }
    }
    true
}

/// Create-path pin normalization: alias-only storage becomes
/// canonical before ensure/validation read it.
fn normalize_security_pin_aliases(security: &mut Value) {
    let source = security.clone();
    if let Some(map) = security.as_object_mut() {
        normalize_pin_group(map, &source, CERT_FINGERPRINT_KEYS, "certFingerprint");
        normalize_pin_group(
            map,
            &source,
            CERT_PUBLIC_KEY_FINGERPRINT_KEYS,
            "certPublicKeyFingerprint",
        );
    }
}

/// An update payload naming a different protocol than the stored
/// row is an explicit error, never a silent ignore (the row would
/// keep the old protocol while the operator believes it changed)
/// and never a protocol rewrite (credentials/settings shapes are
/// protocol-specific). Absent/empty protocol keeps the stored one.
fn validate_update_protocol(req: &Value, stored: &str) -> Result<(), String> {
    match req.get("protocol") {
        None | Some(Value::Null) => Ok(()),
        Some(v) => {
            let Some(submitted) = v.as_str() else {
                return Err("protocol 必须是字符串".into());
            };
            let submitted = submitted.trim();
            if submitted.is_empty()
                || submitted.eq_ignore_ascii_case(stored.trim())
            {
                Ok(())
            } else {
                Err(format!(
                    "入站协议不可修改：存量协议为 {}，提交协议为 {}，已拒绝保存（请新建入站）",
                    stored.trim(),
                    submitted
                ))
            }
        }
    }
}

/// Tags on update: an absent `tags` field keeps the stored tags
/// (partial API edits must not wipe them), while an explicitly
/// submitted value — including an empty array — replaces them.
fn resolve_update_tags(req: &Value, stored: &str) -> String {
    match req.get("tags") {
        None => stored.to_string(),
        Some(_) => encode_tags_field(req),
    }
}

pub async fn inbound_update(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("入站ID不能为空");
    }
    let name = str_field(&req, &["name"]);
    for key in ["port", "sharePort", "rateUpMbps", "rateDownMbps"] {
        if let Err(e) = validate_int_field(&req, key) {
            return err_msg(e);
        }
    }
    let mut port = i64_field(&req, &["port"], 0);
    if name.is_empty() || !(0..=65535).contains(&port) {
        return err_msg("入站名称不能为空且端口需在 1-65535 之间（留空保留原端口）");
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let row: Option<InboundUpdateRow> = conn
        .query_row(
            "SELECT kernel_id, node_id, protocol, settings, security, outbound_id, split_rules, default_block, outbound_ip_strategy, port, extra, share_address_mode, share_host, transport, mux_port, tags, enabled, listen, share_port, remark, relay_only, accept_proxy_protocol, relay_whitelist, whitelist_extra, rate_up_mbps, rate_down_mbps FROM node_inbound WHERE id = ?1",
            params![id],
            |r| {
                Ok((
                    r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?,
                    r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?,
                    r.get(12)?, r.get(13)?, r.get(14)?, r.get(15)?, r.get(16)?, r.get(17)?,
                    r.get(18)?, r.get(19)?, r.get(20)?, r.get(21)?, r.get(22)?, r.get(23)?,
                    r.get(24)?, r.get(25)?,
                ))
            },
        )
        .optional()
        .ok()
        .flatten();
    let Some((kernel_id, node_id, protocol, cur_settings_s, cur_security_s, cur_outbound_id, cur_split_rules, cur_default_block, cur_ip_strategy, cur_port, cur_extra_s, cur_share_mode, cur_share_host, cur_transport_s, cur_mux_port, cur_tags, cur_enabled, cur_listen, cur_share_port, cur_remark, cur_relay_only, cur_accept_proxy_protocol, cur_relay_whitelist, cur_whitelist_extra, cur_rate_up, cur_rate_down)) = row else {
        return err_msg("入站不存在");
    };
    if let Err(e) = validate_update_protocol(&req, &protocol) {
        return err_msg(e);
    }
    // Port cleared while editing keeps the current port: silently moving
    // an existing inbound would break every issued share link/subscription.
    // (Create is the path where an empty port auto-allocates.)
    if port == 0 {
        port = cur_port;
    }
    let now = Utc::now().timestamp_millis();

    let cur_settings: Value = serde_json::from_str(&cur_settings_s).unwrap_or_else(|_| json!({}));
    let cur_security: Value = serde_json::from_str(&cur_security_s).unwrap_or_else(|_| json!({}));
    // Server-side preservation (double insurance with the frontend
    // merge): unmodeled stored keys survive, modeled keys the form
    // cleared stay cleared, explicit null/[] clears anything.
    let mut settings = match req.get("settings") {
        Some(v) => merge_preserved_object(
            &cur_settings,
            v.clone(),
            MODELED_SETTINGS_KEYS,
            DERIVED_SETTINGS_KEYS,
        ),
        None => cur_settings.clone(),
    };
    if protocol.eq_ignore_ascii_case("shadowsocks") && !settings.get("method").and_then(|v| v.as_str()).is_some_and(|s| !s.is_empty()) {
        if let Some(m) = cur_settings.get("method").and_then(|v| v.as_str()).filter(|s| !s.is_empty()) {
            settings["method"] = json!(m);
        }
    }
    let mut security_val = merged_security(&req, &cur_security);
    ensure_inbound_credentials(&protocol, &mut settings, &mut security_val, Some(&cur_security));
    // Toggling per-subscription SS users changes who knows the server
    // PSK: in shared mode every subscriber held it, in per-user mode
    // it must not remain valid for them (and vice versa). Rotate the
    // server password unless the operator already changed it.
    if protocol.eq_ignore_ascii_case("shadowsocks") {
        let cur_method = cur_settings.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let new_method = settings.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let was = ss_subscription_users_enabled(&cur_settings, cur_method);
        let now_on = ss_subscription_users_enabled(&settings, new_method);
        let cur_pw = cur_settings.get("password").and_then(|v| v.as_str()).unwrap_or("");
        let new_pw = settings.get("password").and_then(|v| v.as_str()).unwrap_or("");
        if was != now_on && !cur_pw.is_empty() && cur_pw == new_pw {
            let m = if new_method.is_empty() { "aes-256-gcm" } else { new_method };
            settings["password"] = json!(generate_ss2022_password(m));
        }
    }
    drop(conn);
    if let Err(e) =
        ensure_vless_encryption(&state, node_id, &protocol, &mut settings, Some(&cur_settings)).await
    {
        return err_msg(e);
    }
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let outbound_id = if req.get("outboundId").is_some() {
        i64_field(&req, &["outboundId"], 0)
    } else {
        cur_outbound_id
    };
    let split_rules = req
        .get("splitRules")
        .map(|v| v.to_string())
        .unwrap_or(cur_split_rules);
    let default_block = if req.get("defaultBlock").is_some() {
        if bool_field(&req, &["defaultBlock"], false) { 1 } else { 0 }
    } else {
        cur_default_block
    };
    let outbound_ip_strategy = if req.get("outboundIpStrategy").is_some() {
        let s = str_field(&req, &["outboundIpStrategy"]);
        if s.is_empty() { "auto".into() } else { s }
    } else if cur_ip_strategy.is_empty() {
        "auto".into()
    } else {
        cur_ip_strategy
    };

    // Advanced config + share address mode: previously missing from
    // the UPDATE, so edits to both were silently discarded.
    let extra = match parse_extra_payload(&req, Some(&cur_extra_s)) {
        Ok(v) => v,
        Err(e) => return err_msg(e),
    };
    let share_host_eff = if req.get("shareHost").is_some() {
        str_field(&req, &["shareHost"])
    } else {
        cur_share_host.clone()
    };
    let share_address_mode = {
        // Validate custom mode against the effective host.
        let mut probe = req.clone();
        if let Some(obj) = probe.as_object_mut() {
            obj.insert("shareHost".into(), json!(share_host_eff));
        }
        match parse_share_address_mode(&probe, Some(&cur_share_mode)) {
            Ok(v) => v,
            Err(e) => return err_msg(e),
        }
    };
    // Absent `enabled` keeps the stored state: a partial edit
    // must not silently re-enable a disabled inbound.
    let effective_enabled = if req.get("enabled").is_some() {
        bool_field(&req, &["enabled"], true)
    } else {
        cur_enabled != 0
    };
    // Absent optional fields keep their stored values: a partial edit
    // must not relax listen/relay-only/whitelist/rate-limit settings
    // or reset the custom share port.
    let listen_eff = if req.get("listen").is_some() {
        let l = str_field(&req, &["listen"]);
        if l.is_empty() { "::".to_string() } else { l }
    } else {
        cur_listen.clone()
    };
    let share_port_eff = if req.get("sharePort").is_some() {
        i64_field(&req, &["sharePort"], 0)
    } else {
        cur_share_port
    };
    if !(0..=65535).contains(&share_port_eff) {
        return err_msg("sharePort 需在 1-65535 之间（0 表示使用入站端口）");
    }
    let remark_eff = if req.get("remark").is_some() {
        str_field(&req, &["remark"])
    } else {
        cur_remark.clone()
    };
    let relay_only_eff = if req.get("relayOnly").is_some() {
        bool_field(&req, &["relayOnly"], false)
    } else {
        cur_relay_only != 0
    };
    let accept_proxy_eff = if req.get("acceptProxyProtocol").is_some() {
        bool_field(&req, &["acceptProxyProtocol"], false)
    } else {
        cur_accept_proxy_protocol != 0
    };
    let relay_whitelist_eff = if req.get("relayWhitelist").is_some() {
        bool_field(&req, &["relayWhitelist"], false)
    } else {
        cur_relay_whitelist != 0
    };
    let whitelist_extra_eff = if req.get("whitelistExtra").is_some() {
        str_field(&req, &["whitelistExtra"])
    } else {
        cur_whitelist_extra.clone()
    };
    let rate_up_eff = if req.get("rateUpMbps").is_some() {
        i64_field(&req, &["rateUpMbps"], 0)
    } else {
        cur_rate_up
    };
    let rate_down_eff = if req.get("rateDownMbps").is_some() {
        i64_field(&req, &["rateDownMbps"], 0)
    } else {
        cur_rate_down
    };
    {
        let ktype = resolve_kernel_type(
            &conn,
            kernel_id,
            &str_field(&req, &["kernelType"]),
        );
        let extra_val: Value = serde_json::from_str(&extra).unwrap_or_else(|_| json!({}));
        let transport_val = merged_transport(&req, &cur_transport_s);
        // Backfill masked ACME DNS secrets from cur_security BEFORE
        // validating the inbound combo so editing any field of an
        // existing ACME DNS-01 inbound does not fail missing-secret checks.
        if let Err(e) =
            preserve_and_validate_acme(&mut security_val, Some(&cur_security), &ktype)
        {
            return err_msg(e);
        }
        if let Err(e) = validate_accept_proxy_protocol(&req, &ktype, &protocol) {
            return err_msg(e);
        }
        if let Err(e) = validate_listen_field(&req) {
            return err_msg(e);
        }
        if let Err(e) = validate_inbound_combo_pub(
            &ktype, &protocol, &transport_val, &security_val, &settings, &extra_val,
        ) {
            return err_msg(e);
        }
        if let Err(e) = validate_port_overlap(
            &conn,
            node_id,
            id,
            &name,
            &protocol,
            port,
            cur_mux_port,
            &transport_val,
            &settings,
            &extra_val,
            effective_enabled,
        ) {
            return err_msg(e);
        }
    }

    // ACME DNS precheck (warning only): drop the DB connection
    // before the bounded DNS lookup, then re-acquire for the UPDATE.
    drop(conn);
    let dns_warning = if effective_enabled {
        acme_dns_precheck_warning(&state, node_id, kernel_id, &security_val).await
    } else {
        None
    };
    let transport_eff = merged_transport(&req, &cur_transport_s).to_string();
    let tags_eff = resolve_update_tags(&req, &cur_tags);
    let update_result: Result<(), ApiResult> = (|| {
        let Ok(mut conn) = state.db.get() else {
            return Err(err_code(-2, "数据库错误"));
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return Err(err_code(-2, "数据库事务开启失败")),
        };
        {
            let transport_val: Value =
                serde_json::from_str(&transport_eff).unwrap_or_else(|_| json!({}));
            let extra_val: Value = serde_json::from_str(&extra).unwrap_or_else(|_| json!({}));
            if let Err(e) = validate_port_overlap(
                &tx,
                node_id,
                id,
                &name,
                &protocol,
                port,
                cur_mux_port,
                &transport_val,
                &settings,
                &extra_val,
                effective_enabled,
            ) {
                return Err(err_msg(e));
            }
        }
        let update_res = tx.execute(
            "UPDATE node_inbound SET name = ?1, port = ?2, listen = ?3, transport = ?4, security = ?5, settings = ?6, share_host = ?7, share_port = ?8, remark = ?9, relay_only = ?10, accept_proxy_protocol = ?11, relay_whitelist = ?12, whitelist_extra = ?13, enabled = ?14, rate_up_mbps = ?15, rate_down_mbps = ?16, tags = ?17, outbound_id = ?18, split_rules = ?19, default_block = ?20, outbound_ip_strategy = ?21, updated_time = ?22, extra = ?23, share_address_mode = ?24 WHERE id = ?25",
            params![
                name,
                port,
                listen_eff,
                transport_eff,
                security_val.to_string(),
                settings.to_string(),
                share_host_eff,
                share_port_eff,
                remark_eff,
                if relay_only_eff { 1 } else { 0 },
                if accept_proxy_eff { 1 } else { 0 },
                if relay_whitelist_eff { 1 } else { 0 },
                whitelist_extra_eff,
                if effective_enabled { 1 } else { 0 },
                rate_up_eff,
                rate_down_eff,
                tags_eff,
                outbound_id,
                split_rules,
                default_block,
                outbound_ip_strategy,
                now,
                extra,
                share_address_mode,
                id,
            ],
        );
        match update_res {
            Ok(1) => {}
            Ok(_) => return Err(err_msg("入站不存在，未保存")),
            Err(e) => return Err(err_code(-2, format!("更新入站失败，未保存: {e}"))),
        }
        if tx.commit().is_err() {
            return Err(err_code(-2, "提交入站更新失败，未保存"));
        }
        Ok(())
    })();
    if let Err(resp) = update_result {
        return resp;
    }

    let sync_error = sync_kernel_reporting(&state, kernel_id, node_id).await;
    let ref_errors = sync_chain_referencers(&state, id).await;
    ok_saved_with_dns_warning(id, merge_sync_errors(sync_error, ref_errors), dns_warning)
}

/// Re-sync kernels whose inbounds chain to `target_id` (default
/// outbound or a proxy split rule). Target edit/disable/delete must
/// re-render referencers — otherwise their running config keeps the
/// stale chain outbound (old endpoint/credentials) indefinitely.
/// A deleted/disabled/SSRF-rejected target renders as block.
/// Returns one message per failed referencer sync so callers can
/// surface it instead of claiming the change was delivered.
async fn sync_chain_referencers(state: &AppState, target_id: i64) -> Vec<String> {
    let kernels: Vec<(i64, i64)> = {
        let Ok(conn) = state.db.get() else {
            return vec!["数据库错误，链式引用入站未下发".into()];
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT kernel_id, node_id, outbound_id, split_rules FROM node_inbound WHERE kernel_id > 0 AND id != ?1",
        ) else {
            return vec!["数据库错误，链式引用入站未下发".into()];
        };
        let rows: Vec<(i64, i64, i64, String)> = match stmt.query_map(params![target_id], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        }) {
            Ok(it) => match it.collect::<Result<Vec<_>, _>>() {
                Ok(rows) => rows,
                Err(_) => return vec!["数据库错误，链式引用入站未下发".into()],
            },
            Err(_) => return vec!["数据库错误，链式引用入站未下发".into()],
        };
        let mut seen = std::collections::HashSet::new();
        rows.into_iter()
            .filter(|(_, _, outbound_id, split_rules)| {
                *outbound_id == target_id
                    || serde_json::from_str::<Value>(split_rules)
                        .ok()
                        .and_then(|v| v.as_array().cloned())
                        .is_some_and(|rules| {
                            rules.iter().any(|r| {
                                r.get("action").and_then(|a| a.as_str()) == Some("proxy")
                                    && r.get("outboundId").and_then(|a| a.as_i64())
                                        == Some(target_id)
                            })
                        })
            })
            .map(|(kid, nid, _, _)| (kid, nid))
            .filter(|pair| seen.insert(*pair))
            .collect()
    };
    let mut errors = Vec::new();
    for (kid, nid) in kernels {
        // Offline referencer nodes keep the stale chain
        // outbound: that is a sync error to surface, not a skip.
        if let Some(e) = sync_kernel_reporting(state, kid, nid).await {
            tracing::warn!(kernel_id = kid, target = target_id, error = %e, "sync chain referencer failed");
            errors.push(format!("链式引用入站下发失败: {e}"));
        }
    }
    errors
}

pub async fn inbound_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let (row, relay_nodes) = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let row: Option<(i64, i64)> = match tx
            .query_row("SELECT kernel_id, node_id FROM node_inbound WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
        {
            Ok(row) => row,
            Err(e) => return err_code(-2, format!("数据库错误: {e}")),
        };
        if row.is_none() {
            return err_msg("入站不存在");
        }
        let relays: Vec<(i64, i64)> = {
            let mut stmt = match tx.prepare(
                "SELECT nir.forward_id, COALESCE(fp.node_id, 0)
                 FROM node_inbound_relay nir
                 LEFT JOIN forward_port fp ON fp.forward_id = nir.forward_id
                 WHERE nir.inbound_id = ?1 AND nir.managed = 1",
            ) {
                Ok(stmt) => stmt,
                Err(e) => return err_code(-2, format!("数据库错误: {e}")),
            };
            let mapped = match stmt.query_map(params![id], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            }) {
                Ok(mapped) => mapped,
                Err(e) => return err_code(-2, format!("数据库错误: {e}")),
            };
            match mapped.collect::<Result<Vec<_>, _>>() {
                Ok(rows) => rows,
                Err(e) => return err_code(-2, format!("数据库错误: {e}")),
            }
        };

        let mut r_nodes = HashSet::new();
        for (fid, nid) in relays {
            if nid > 0 {
                r_nodes.insert(nid);
            }
            for sql in [
                "DELETE FROM forward_port WHERE forward_id = ?1",
                "DELETE FROM nft_rule_binding WHERE forward_id = ?1",
                "DELETE FROM forward_unblock_pending WHERE forward_id = ?1",
                "DELETE FROM nft_counter_state WHERE forward_id = ?1",
                "DELETE FROM forward WHERE id = ?1",
            ] {
                if let Err(e) = tx.execute(sql, params![fid]) {
                    return err_code(-2, format!("删除入站中继失败，未删除: {e}"));
                }
            }
        }
        for sql in [
            "DELETE FROM node_inbound_relay WHERE inbound_id = ?1",
            "DELETE FROM node_inbound_counter WHERE inbound_id = ?1",
            "DELETE FROM inbound_probe_result WHERE inbound_id = ?1",
        ] {
            if let Err(e) = tx.execute(sql, params![id]) {
                return err_code(-2, format!("删除入站失败，未删除: {e}"));
            }
        }
        match tx.execute("DELETE FROM node_inbound WHERE id = ?1", params![id]) {
            Ok(0) => return err_msg("入站不存在"),
            Ok(_) => {}
            Err(e) => return err_code(-2, format!("删除入站失败: {e}")),
        }
        // Dangling selector references must not survive to be
        // adopted by a future inbound reusing this id.
        for table in ["subscription", "node_group"] {
            if let Err(e) =
                crate::routes::subscription::prune_id_refs(&tx, table, "inbound_ids", id)
            {
                return err_code(-2, format!("清理{table}入站引用失败，未删除: {e}"));
            }
        }
        if let Err(e) = tx.commit() {
            return err_code(-2, format!("提交入站删除失败: {e}"));
        }
        (row, r_nodes)
    };

    // The row is deleted; a failed/offline re-sync means the
    // node still serves the deleted inbound (and chain
    // referencers still dial it). Report syncError instead of
    // plain success.
    let mut sync_errors: Vec<String> = Vec::new();
    for nid in relay_nodes {
        if is_external_node(&state, nid) {
            continue;
        }
        if !state.ws.is_node_online(nid).await {
            sync_errors.push(format!(
                "节点 {nid} 离线，中继转发规则未下发删除（节点仍运行旧规则）"
            ));
        } else if let Err(e) = sync_node_nft_forwards(&state, nid).await {
            sync_errors.push(format!("中继转发规则下发删除失败: {e}"));
        }
    }
    if let Some((kid, nid)) = row {
        if let Some(e) = sync_kernel_reporting(&state, kid, nid).await {
            sync_errors.push(e);
        }
    }
    sync_errors.extend(sync_chain_referencers(&state, id).await);
    ok_saved(id, merge_sync_errors(None, sync_errors))
}

pub async fn inbound_batch_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let mut success_count = 0usize;
    let mut failures: Vec<Value> = Vec::new();
    let mut sync_errors: Vec<Value> = Vec::new();
    for id in ids {
        let resp = inbound_delete(State(state.clone()), Json(json!({"id": id}))).await;
        if resp.0.code == 0 {
            success_count += 1;
            if let Some(e) = resp
                .0
                .data
                .as_ref()
                .and_then(|d| d.get("syncError"))
                .and_then(|v| v.as_str())
            {
                sync_errors.push(json!({ "id": id, "message": e }));
            }
        } else {
            failures.push(json!({ "id": id, "message": resp.0.msg }));
        }
    }
    let warning = if sync_errors.is_empty() {
        None
    } else {
        Some(format!(
            "已保存，但 {} 个入站下发到节点失败（节点仍运行旧配置）",
            sync_errors.len()
        ))
    };
    ok_with_warning(
        json!({
            "successCount": success_count,
            "failCount": failures.len(),
            "failures": failures,
            "syncErrors": sync_errors,
        }),
        warning,
    )
}

pub async fn inbound_toggle(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let enabled = bool_field(&req, &["enabled"], true);
    let toggle_row: Result<(i64, i64, String), ApiResult> = (|| {
        let Ok(mut conn) = state.db.get() else {
            return Err(err_code(-2, "数据库错误"));
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return Err(err_code(-2, "数据库事务开启失败")),
        };
        let row: Option<(i64, i64, String, String, String, i64, i64, String, String, String)> = tx
            .query_row(
                "SELECT kernel_id, node_id, security, name, protocol, port, mux_port,
                        transport, settings, extra
                 FROM node_inbound WHERE id = ?1",
                params![id],
                |r| {
                    Ok((
                        r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?,
                        r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?,
                    ))
                },
            )
            .optional()
            .ok()
            .flatten();
        let Some((kid, nid, security_s, name, protocol, port, mux_port, transport_s, settings_s, extra_s)) = row else {
            return Err(err_msg("入站不存在"));
        };
        if enabled {
            let parse = |s: &str| serde_json::from_str::<Value>(s).unwrap_or_else(|_| json!({}));
            if let Err(e) = validate_port_overlap(
                &tx,
                nid,
                id,
                &name,
                &protocol,
                port,
                mux_port,
                &parse(&transport_s),
                &parse(&settings_s),
                &parse(&extra_s),
                true,
            ) {
                return Err(err_msg(e));
            }
        }
        match tx.execute(
            "UPDATE node_inbound SET enabled = ?1 WHERE id = ?2",
            params![if enabled { 1 } else { 0 }, id],
        ) {
            Ok(0) => return Err(err_msg("入站不存在")),
            Ok(_) => {}
            Err(e) => return Err(err_code(-2, format!("更新入站状态失败: {e}"))),
        }
        if tx.commit().is_err() {
            return Err(err_code(-2, "提交入站状态失败"));
        }
        Ok((kid, nid, security_s))
    })();
    let (kid, nid, security_s) = match toggle_row {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    // Enabling an ACME inbound re-runs the DNS precheck: the
    // domain may have been re-pointed while it was disabled.
    let dns_warning = if enabled {
        let security: Value = serde_json::from_str(&security_s).unwrap_or_else(|_| json!({}));
        acme_dns_precheck_warning(&state, nid, kid, &security).await
    } else {
        None
    };
    // Saved but not delivered (offline / apply failure) must
    // not read as success: the node keeps the old enabled state.
    let mut sync_errors: Vec<String> = Vec::new();
    if let Some(e) = sync_kernel_reporting(&state, kid, nid).await {
        sync_errors.push(e);
    }
    sync_errors.extend(sync_chain_referencers(&state, id).await);
    ok_saved_with_dns_warning(id, merge_sync_errors(None, sync_errors), dns_warning)
}

pub async fn inbound_batch_toggle(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let enabled = bool_field(&req, &["enabled"], true);
    let mut success_count = 0usize;
    let mut failures: Vec<Value> = Vec::new();
    let mut sync_errors: Vec<Value> = Vec::new();
    let mut dns_warnings: Vec<Value> = Vec::new();
    for id in ids {
        let resp =
            inbound_toggle(State(state.clone()), Json(json!({"id": id, "enabled": enabled}))).await;
        if resp.0.code == 0 {
            success_count += 1;
            if let Some(e) = resp
                .0
                .data
                .as_ref()
                .and_then(|d| d.get("syncError"))
                .and_then(|v| v.as_str())
            {
                sync_errors.push(json!({ "id": id, "message": e }));
            }
            if let Some(w) = resp
                .0
                .data
                .as_ref()
                .and_then(|d| d.get("warning"))
                .and_then(|v| v.as_str())
            {
                dns_warnings.push(json!({ "id": id, "message": w }));
            }
        } else {
            failures.push(json!({ "id": id, "message": resp.0.msg }));
        }
    }
    let mut warning_parts: Vec<String> = Vec::new();
    if !sync_errors.is_empty() {
        warning_parts.push(format!(
            "{} 个入站下发到节点失败（节点仍运行旧配置）",
            sync_errors.len()
        ));
    }
    if !dns_warnings.is_empty() {
        // Carry the first warning verbatim (it names the domain
        // and both IP sets); the rest ride in `dnsWarnings`.
        let first = dns_warnings[0]
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        warning_parts.push(format!(
            "{} 个入站 ACME DNS 预检警告：{first}",
            dns_warnings.len()
        ));
    }
    let warning = if warning_parts.is_empty() {
        None
    } else {
        Some(format!("已保存，但{}", warning_parts.join("；")))
    };
    ok_with_warning(
        json!({
            "successCount": success_count,
            "failCount": failures.len(),
            "failures": failures,
            "syncErrors": sync_errors,
            "dnsWarnings": dns_warnings,
        }),
        warning,
    )
}

pub async fn inbound_tags(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    if ids.is_empty() {
        return err_msg("入站 ID 不能为空，未保存标签");
    }
    let tags = encode_tags_field(&req);
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误，标签未保存");
    };
    let result = (|| -> Result<(usize, usize), String> {
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("数据库事务开启失败，标签未保存: {e}"))?;
        let mut updated = 0usize;
        for id in &ids {
            updated += tx
                .execute(
                    "UPDATE node_inbound SET tags = ?1 WHERE id = ?2",
                    params![tags, id],
                )
                .map_err(|e| format!("保存标签失败，已回滚: {e}"))?;
        }
        tx.commit()
            .map_err(|e| format!("提交标签保存失败: {e}"))?;
        Ok((updated, ids.len() - updated))
    })();
    match result {
        Ok((updated, 0)) => ok(json!({ "updated": updated, "failed": 0 })),
        Ok((updated, failed)) => ok_with_warning(
            json!({ "updated": updated, "failed": failed }),
            Some(format!("标签已保存 {updated} 个，{failed} 个入站不存在")),
        ),
        Err(e) => err_code(-2, e),
    }
}

pub async fn inbound_split(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("入站ID不能为空");
    }
    let rules_val = req
        .get("splitRules")
        .or_else(|| req.get("rules"))
        .cloned()
        .unwrap_or_else(|| json!([]));
    let Some(rules_arr) = rules_val.as_array() else {
        return err_msg("分流规则必须是数组");
    };
    let default_block = if bool_field(&req, &["defaultBlock"], false) { 1 } else { 0 };
    let outbound_id = i64_field(&req, &["outboundId"], 0);
    let outbound_ip_strategy = {
        let s = str_field(&req, &["outboundIpStrategy"]);
        if s.is_empty() { "auto".into() } else { s }
    };
    // Every chain target named by the default exit or a proxy rule.
    let mut target_ids: Vec<i64> = Vec::new();
    if outbound_id > 0 {
        target_ids.push(outbound_id);
    }
    for rule in rules_arr {
        match rule.get("action").and_then(|a| a.as_str()) {
            Some("direct") | Some("block") => {}
            Some("proxy") => {
                let tid = rule.get("outboundId").and_then(|a| a.as_i64()).unwrap_or(0);
                if tid <= 0 {
                    return err_msg("分流规则的 proxy 去向缺少目标入站");
                }
                target_ids.push(tid);
            }
            _ => return err_msg("分流规则 action 必须是 direct/block/proxy"),
        }
    }
    let chain_configured = default_block == 1 || !target_ids.is_empty() || !rules_arr.is_empty();
    let (kernel_id, node_id) = {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let row: Option<(i64, i64)> = conn
            .query_row("SELECT kernel_id, node_id FROM node_inbound WHERE id = ?1", params![id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .ok()
            .flatten();
        let Some((kernel_id, node_id)) = row else {
            return err_msg("入站不存在");
        };
        if chain_configured {
            // Mirror the chain renderer: only xray/sing-box sources can
            // chain, and snell/mieru/wireguard can never be dialed
            // (xray also cannot dial hysteria2/tuic/anytls/naive).
            let source_kernel = resolve_kernel_type(&conn, kernel_id, "");
            let supported: &[&str] = match source_kernel.as_str() {
                "xray" => &["vless", "vmess", "trojan", "shadowsocks", "socks", "http"],
                "singbox" => &[
                    "vless", "vmess", "trojan", "shadowsocks", "socks", "http",
                    "hysteria2", "tuic", "anytls", "naive",
                ],
                _ => {
                    return err_msg(
                        "该入站的内核不支持链式代理/分流（仅 Xray / sing-box 支持），请清空去向与分流规则",
                    );
                }
            };
            for tid in &target_ids {
                if *tid == id {
                    return err_msg("链式代理目标不能是入站自身");
                }
                let proto: Option<String> = conn
                    .query_row(
                        "SELECT protocol FROM node_inbound WHERE id = ?1",
                        params![tid],
                        |r| r.get(0),
                    )
                    .optional()
                    .ok()
                    .flatten();
                let Some(proto) = proto else {
                    return err_msg(format!("链式代理目标入站 {tid} 不存在，请重新选择"));
                };
                if !supported.contains(&proto.trim().to_ascii_lowercase().as_str()) {
                    return err_msg(format!(
                        "目标入站 {tid} 的协议 {proto} 不能作为 {source_kernel} 链式出站（支持: {}）",
                        supported.join("/")
                    ));
                }
            }
        }
        match conn.execute(
            "UPDATE node_inbound SET split_rules = ?1, default_block = ?2, outbound_id = ?3, outbound_ip_strategy = ?4, updated_time = ?5 WHERE id = ?6",
            params![rules_val.to_string(), default_block, outbound_id, outbound_ip_strategy, Utc::now().timestamp_millis(), id],
        ) {
            Ok(0) => return err_msg("入站不存在"),
            Ok(_) => {}
            Err(e) => return err_code(-2, format!("保存分流失败: {e}")),
        }
        (kernel_id, node_id)
    };
    // A failed sync must not read as success: the row is saved but the
    // node still runs the old routing, so return an error the UI
    // toasts (and keeps the dialog open) instead of 已保存并下发.
    let mut errors: Vec<String> = Vec::new();
    if let Some(e) = sync_kernel_reporting(&state, kernel_id, node_id).await {
        errors.push(e);
    }
    errors.extend(sync_chain_referencers(&state, id).await);
    if !errors.is_empty() {
        return err_msg(format!(
            "已保存，但下发到节点失败（节点仍运行旧配置）: {}",
            errors.join("; ")
        ));
    }
    ok_empty()
}

pub async fn inbound_reset_traffic(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    match conn.execute(
        "UPDATE node_inbound SET upload_bytes = 0, download_bytes = 0 WHERE id = ?1",
        params![id],
    ) {
        Ok(0) => err_msg("入站不存在，未重置"),
        Ok(_) => ok_empty(),
        Err(e) => err_code(-2, format!("重置入站流量失败: {e}")),
    }
}

/// Rotate every credential half stored on a local inbound, in
/// place. Returns false when the protocol has no inbound
/// credential to rotate (naive/mieru authenticate
/// per-subscription; a stray imported `password` key on such a
/// row is not a server credential and rotating it would claim
/// a revocation that never happened).
///
/// Alias spellings that other paths still read (`psk`,
/// `obfs-password`, security `password`, reality
/// `privateKey`/`publicKey`/`shortId(s)`, WG `peerPublicKey`)
/// are updated to the new value when present: rotating only
/// the canonical key left the old credential readable — and,
/// where a reader prefers the alias, still valid.
fn rotate_inbound_credentials(
    protocol: &str,
    settings: &mut Value,
    security: &mut Value,
) -> bool {
    let proto = protocol.trim().to_ascii_lowercase();
    if matches!(proto.as_str(), "naive" | "mieru") {
        return false;
    }
    let set_aliases = |obj: &mut Value, canonical: &str, aliases: &[&str], value: Value| {
        if let Some(map) = obj.as_object_mut() {
            for alias in aliases {
                if map.contains_key(*alias) {
                    map.insert(alias.to_string(), value.clone());
                }
            }
            map.insert(canonical.to_string(), value);
        }
    };
    let mut rotated = false;
    if settings.get("uuid").is_some() || matches!(proto.as_str(), "vless" | "vmess" | "tuic") {
        settings["uuid"] = json!(Uuid::new_v4().to_string());
        rotated = true;
    }
    if proto == "shadowsocks" {
        let method = settings
            .get("method")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("2022-blake3-aes-128-gcm")
            .to_string();
        settings["method"] = json!(&method);
        let password = generate_ss2022_password(&method);
        set_aliases(settings, "password", &["psk"], json!(password));
        rotated = true;
    } else if proto == "wireguard" {
        // Server keypair. `peerPublicKey` is the client half's
        // public key on a native row (derived, see
        // DERIVED_SETTINGS_KEYS): it is not the server public
        // key, so it must not be overwritten with the new
        // server key — but a stale copy under the server-key
        // aliases must follow the rotation.
        let (sk, pk) = generate_wireguard_keypair();
        set_aliases(settings, "privateKey", &["private-key"], json!(sk));
        settings["publicKey"] = json!(pk);
        rotated = true;
    } else if settings.get("password").is_some()
        || settings.get("psk").is_some()
        || matches!(
            proto.as_str(),
            "trojan" | "hysteria2" | "tuic" | "anytls" | "snell" | "socks" | "http"
        )
    {
        let password = Uuid::new_v4().simple().to_string();
        set_aliases(settings, "password", &["psk"], json!(password));
        rotated = true;
    }
    // Hysteria2 obfs password is a shared credential handed to
    // every client alongside the auth password; rotating only
    // the latter left half the distributed secret valid. Every
    // spelling (incl. type-specific gecko/salamander keys and
    // the nested obfs object) follows the rotation.
    const OBFS_PWD_ALIASES: &[&str] = &[
        "obfs-password",
        "obfs_password",
        "geckoPassword",
        "gecko-password",
        "gecko_password",
        "salamanderPassword",
        "salamander-password",
        "salamander_password",
    ];
    let obfs_obj_has_pwd = settings
        .get("obfs")
        .and_then(|o| o.as_object())
        .is_some_and(|o| {
            o.contains_key("password")
                || OBFS_PWD_ALIASES.iter().any(|k| o.contains_key(*k))
                || o.contains_key("obfsPassword")
        });
    if settings.get("obfsPassword").is_some()
        || OBFS_PWD_ALIASES.iter().any(|k| settings.get(k).is_some())
        || obfs_obj_has_pwd
    {
        let obfs_password = Uuid::new_v4().simple().to_string();
        set_aliases(
            settings,
            "obfsPassword",
            OBFS_PWD_ALIASES,
            json!(obfs_password.clone()),
        );
        if let Some(obj) = settings
            .get_mut("obfs")
            .and_then(|o| o.as_object_mut())
        {
            for alias in ["password", "obfsPassword"]
                .into_iter()
                .chain(OBFS_PWD_ALIASES.iter().copied())
            {
                if obj.contains_key(alias) {
                    obj.insert(alias.to_string(), json!(obfs_password));
                }
            }
        }
        rotated = true;
    }
    let security_type = security
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if security_type == "reality" {
        let (sk, pk) = generate_reality_keypair();
        let short_id = generate_reality_short_id();
        set_aliases(security, "realityPrivateKey", &["privateKey"], json!(sk));
        set_aliases(
            security,
            "realityPublicKey",
            &["publicKey", "public-key", "pbk"],
            json!(pk),
        );
        set_aliases(
            security,
            "realityShortIds",
            &["shortIds"],
            json!([short_id.clone()]),
        );
        // Singular short-id spellings hold one id, not a list.
        if let Some(map) = security.as_object_mut() {
            for alias in ["realityShortId", "shortId", "sid"] {
                if map.contains_key(alias) {
                    map.insert(alias.to_string(), json!(short_id));
                }
            }
        }
        rotated = true;
    } else if security_type == "shadowtls" {
        let password = Uuid::new_v4().simple().to_string();
        set_aliases(
            security,
            "shadowTlsPassword",
            &[
                "password",
                "shadow-tls-password",
                "shadow_tls_password",
                "shadowTlsPass",
                "shadow-tls-pass",
            ],
            json!(password),
        );
        rotated = true;
    }
    rotated
}

fn inbound_rotation_effective(protocol: &str, settings: &Value, security: &Value) -> bool {
    let proto = protocol.trim().to_ascii_lowercase();
    if matches!(proto.as_str(), "shadowsocks" | "snell" | "wireguard") {
        return true;
    }
    let sec = security
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if matches!(sec.as_str(), "reality" | "shadowtls") {
        return true;
    }
    if proto == "hysteria2" {
        const OBFS_KEYS: &[&str] = &[
            "obfsPassword",
            "obfs-password",
            "obfs_password",
            "geckoPassword",
            "gecko-password",
            "gecko_password",
            "salamanderPassword",
            "salamander-password",
            "salamander_password",
        ];
        if settings
            .get("obfsPassword")
            .is_some_and(|v| !v.is_null())
            || OBFS_KEYS.iter().any(|k| settings.get(*k).is_some_and(|v| !v.is_null()))
            || settings
                .get("obfs")
                .and_then(|o| o.as_object())
                .is_some_and(|o| {
                    o.contains_key("password")
                        || o.contains_key("obfsPassword")
                        || OBFS_KEYS.iter().any(|k| o.contains_key(*k))
                })
        {
            return true;
        }
    }
    false
}

pub async fn inbound_regenerate(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let regen: Result<(i64, i64), ApiResult> = (|| {
        let Ok(mut conn) = state.db.get() else {
            return Err(err_code(-2, "数据库错误"));
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return Err(err_code(-2, "数据库事务开启失败")),
        };
        let row: Option<(i64, i64, String, String, String, i64, i32)> = match tx
            .query_row(
                "SELECT kernel_id, node_id, protocol, settings, security, source_id, COALESCE(external, 0) FROM node_inbound WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            )
            .optional()
        {
            Ok(row) => row,
            Err(e) => return Err(err_code(-2, format!("数据库错误: {e}"))),
        };
        let Some((kid, nid, protocol, settings_s, security_s, source_id, external)) = row else {
            return Err(err_msg("入站不存在，未重新生成凭据"));
        };
        // Imported/remote nodes carry the *upstream* credential:
        // rotating it locally only diverges from the source (the
        // next refresh overwrites it, and meanwhile subscriptions
        // hand out a credential the upstream server rejects).
        if external != 0 || source_id > 0 || kid <= 0 {
            return Err(err_msg(
                "外部导入/远程源节点不能在本地重新生成凭据（凭据由上游决定，刷新会覆盖）；如需吊销请在上游轮换后刷新订阅源",
            ));
        }
        let mut settings: Value = serde_json::from_str(&settings_s).unwrap_or_else(|_| json!({}));
        let mut security: Value = serde_json::from_str(&security_s).unwrap_or_else(|_| json!({}));
        if !settings.is_object() || !security.is_object() {
            return Err(err_msg("入站 settings/security 不是对象，未重新生成凭据"));
        }
        if !inbound_rotation_effective(&protocol, &settings, &security) {
            // Multi-user protocols authenticate with per-subscription
            // (and admin/global) client credentials, not the inbound's
            // settings uuid/password. Rotating those dead fields and
            // reporting success would falsely claim a revocation.
            return Err(err_msg(format!(
                "协议 {protocol} 的客户端凭据由订阅/管理员凭据独立下发，入站本身没有可重新生成的共享凭据；未做任何轮换，如需吊销请重置对应订阅或轮换 admin/global 凭据"
            )));
        }
        if !rotate_inbound_credentials(&protocol, &mut settings, &mut security) {
            return Err(err_msg(format!(
                "协议 {protocol} 没有可重新生成的入站凭据（凭据由订阅下发），未做任何轮换；如需吊销请重置对应订阅"
            )));
        }
        match tx.execute(
            "UPDATE node_inbound SET settings = ?1, security = ?2, updated_time = ?3 WHERE id = ?4",
            params![settings.to_string(), security.to_string(), Utc::now().timestamp_millis(), id],
        ) {
            Ok(0) => return Err(err_msg("入站不存在，未重新生成凭据")),
            Ok(_) => {}
            Err(e) => return Err(err_code(-2, format!("重新生成凭据回写失败: {e}"))),
        }
        if tx.commit().is_err() {
            return Err(err_code(-2, "提交凭据轮换失败"));
        }
        Ok((kid, nid))
    })();
    let (kid, nid) = match regen {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    // New credentials saved but not delivered: the node (and
    // chain referencers dialing this inbound) still use the
    // old ones. Surface syncError, never plain success.
    let mut sync_errors: Vec<String> = Vec::new();
    if let Some(e) = sync_kernel_reporting(&state, kid, nid).await {
        sync_errors.push(e);
    }
    sync_errors.extend(sync_chain_referencers(&state, id).await);
    ok_saved(id, merge_sync_errors(None, sync_errors))
}

pub async fn inbound_share(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let row = conn
        .query_row(
            "SELECT ib.name, ib.protocol, COALESCE(ib.share_host, ''),
                    CASE WHEN ib.share_port > 0 THEN ib.share_port ELSE ib.port END,
                    ib.settings, ib.transport, ib.security, ib.extra, ib.remark,
                    ib.relay_only, ib.accept_proxy_protocol,
                    COALESCE(ib.share_address_mode, 'auto'),
                    COALESCE(n.server_ip, ''), COALESCE(n.server_ip_v4, ''),
                    COALESCE(n.server_ip_v6, ''), ib.source_id, COALESCE(ib.external, 0),
                    COALESCE(rs.relay_only, 0)
             FROM node_inbound ib LEFT JOIN node n ON n.id = ib.node_id
             LEFT JOIN remote_source rs ON rs.id = ib.source_id
             WHERE ib.id = ?1",
            params![id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, i32>(9)? != 0,
                    r.get::<_, i32>(10)? != 0,
                    r.get::<_, String>(11)?,
                    r.get::<_, String>(12)?,
                    r.get::<_, String>(13)?,
                    r.get::<_, String>(14)?,
                    r.get::<_, i64>(15)?,
                    r.get::<_, i32>(16)? != 0,
                    r.get::<_, i32>(17)? != 0,
                ))
            },
        )
        .optional()
        .ok()
        .flatten();
    let Some((
        name, protocol, share_host, port, settings_s, transport_s, security_s, extra_s, remark,
        relay_only_flag, accept_proxy_protocol, share_mode, server_ip, server_ip_v4, server_ip_v6,
        source_id, external_flag, source_relay_only,
    )) = row
    else {
        return err_msg("入站不存在");
    };
    // Same口径 as subscriptions: relayOnly (or PROXY-protocol accept,
    // or a relay-only remote source) must never expose the direct
    // address, including to the admin share preview — otherwise the
    // preview leaks exactly what the relay is meant to hide.
    let relay_only = relay_only_flag
        || accept_proxy_protocol
        || (source_id > 0 && source_relay_only);
    let settings: Value = serde_json::from_str(&settings_s).unwrap_or_else(|_| json!({}));
    let mut extra = normalize_extra(&serde_json::from_str(&extra_s).unwrap_or_else(|_| json!({})));
    // Imported/external nodes keep their upstream credential; the
    // admin client must never be presented to them.
    let is_external = external_flag || source_id > 0;
    if is_external {
        if !extra.is_object() {
            extra = json!({});
        }
        extra["_external"] = json!(true);
        extra["_sourceId"] = json!(source_id);
    }
    let base = ShareNode {
        id,
        name: name.clone(),
        protocol: protocol.clone(),
        server: String::new(),
        port: 0,
        settings,
        transport: serde_json::from_str(&transport_s).unwrap_or_else(|_| json!({})),
        security: serde_json::from_str(&security_s).unwrap_or_else(|_| json!({})),
        extra: extra.clone(),
        region: String::new(),
        tags: String::new(),
        remark,
    };
    // Direct-share links use the dedicated admin client credential, which
    // is rendered into every inbound's client list; the inbound's own
    // settings credential is no longer a usable client credential.
    let admin_cred = match ensure_client_credential_result(&conn, "admin") {
        Ok(cred) => cred,
        Err(e) => return err_code(-2, format!("生成分享链接失败: {e}")),
    };
    let (cred_uuid, cred_password, cred_username): (Option<&str>, Option<&str>, Option<&str>) =
        if is_external {
            (None, None, None)
        } else {
            (Some(&admin_cred.uuid), Some(&admin_cred.password), Some("admin"))
        };

    let make_entry = |node: &ShareNode, kind: &str, fell_back: bool| -> Value {
        // Snell has no common link format (Surge line only) and
        // WireGuard is shared as a config file; both get uri="" so
        // the UI offers the right copy action.
        let uri = if matches!(node.protocol.as_str(), "snell" | "wireguard") {
            String::new()
        } else {
            build_share_uri(node, cred_uuid, cred_password, cred_username).unwrap_or_default()
        };
        let mihomo = crate::kernel::subscription::render_mihomo_proxy_yaml(
            node, cred_uuid, cred_password, cred_username,
        );
        let surge = render_surge_proxy_line(node, cred_uuid, cred_password, cred_username);
        let conf = if node.protocol == "wireguard" {
            wireguard_client_conf(node)
        } else {
            String::new()
        };
        json!({
            "kind": kind,
            "name": node.name,
            "host": node.server,
            "port": node.port,
            "uri": uri,
            "mihomo": mihomo,
            "surge": surge,
            "conf": conf,
            "direct": kind == "direct",
            "shareAddressMode": share_mode,
            "shareAddressFallback": fell_back,
        })
    };

    let mut entries: Vec<Value> = Vec::new();
    if !relay_only {
        let (resolved, fell_back) = resolve_share_address(
            &share_mode,
            &share_host,
            &server_ip,
            &server_ip_v4,
            &server_ip_v6,
        );
        let server = if !resolved.is_empty() {
            resolved
        } else {
            extra
                .get("server")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        if !server.is_empty() && port > 0 && port <= 65535 {
            let direct = ShareNode {
                server,
                port: port as u16,
                ..base.clone()
            };
            entries.push(make_entry(&direct, "direct", fell_back));
        }
    }
    // Relay entries (enabled forwards with a hop-0 entry), same
    // selection as subscription rendering.
    let relay_rows: Vec<(String, String, i64, String, String)> = conn
        .prepare(
            "SELECT r.name, r.share_host, COALESCE(fp.port, 0),
                    COALESCE(n.server_ip, ''), COALESCE(n.server_ip_v4, '')
             FROM node_inbound_relay r
             JOIN forward f ON f.id = r.forward_id AND f.status = 1
             LEFT JOIN forward_port fp ON fp.forward_id = r.forward_id AND fp.hop_index = 0
             LEFT JOIN node n ON n.id = fp.node_id
             WHERE r.inbound_id = ?1 ORDER BY r.id ASC",
        )
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map(params![id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .ok()
            .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    for (relay_name, relay_share_host, relay_port, relay_ip, relay_v4) in relay_rows {
        let host = [relay_share_host, relay_v4, relay_ip]
            .into_iter()
            .map(|h| h.trim().to_string())
            .find(|h| !h.is_empty())
            .unwrap_or_default();
        if host.is_empty() || relay_port <= 0 || relay_port > 65535 {
            continue;
        }
        let mut relay_base = base.clone();
        // Port hopping is landing-side only; relay entries are a
        // single forwarded port.
        if let Some(obj) = relay_base.settings.as_object_mut() {
            obj.remove("portHopping");
            obj.remove("ports");
            obj.remove("mport");
        }
        let relay_node = ShareNode {
            name: if relay_name.trim().is_empty() {
                name.clone()
            } else {
                relay_name
            },
            server: host,
            port: relay_port as u16,
            ..relay_base
        };
        entries.push(make_entry(&relay_node, "relay", false));
    }
    ok(json!(entries))
}

/// WireGuard client config for the inbound's single peer (the peer
/// private key is the client half, rendered only into admin share /
/// subscriptions the admin entitled — same as before).
///
/// Every field reads through render::wg_fields, the same unified
/// alias table the kernel render applies: PSK / allowedIps / DNS /
/// keepalive / address aliases cannot diverge between what the
/// kernel enforces and what the conf tells the client. DNS and
/// PersistentKeepalive are emitted only when stored — hardcoding
/// 1.1.1.1 / 25 would silently override the operator's (or the
/// upstream's) choice. Invalid stored fields yield no conf rather
/// than a broken one.
fn wireguard_client_conf(node: &ShareNode) -> String {
    let external = node
        .extra
        .get("_external")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || node
            .extra
            .get("_sourceId")
            .and_then(|v| v.as_i64())
            .is_some_and(|id| id > 0);
    let get = |keys: &[&str]| -> String {
        keys.iter()
            .find_map(|key| node.settings.get(*key).and_then(|v| v.as_str()))
            .unwrap_or("")
            .trim()
            .to_string()
    };
    // Client half: peerPrivateKey; privateKey only on external
    // nodes (on a native inbound it is the server key).
    let mut client_key = get(&["peerPrivateKey"]);
    if client_key.is_empty() && external {
        client_key = get(&["privateKey"]);
    }
    // Server half: publicKey; peerPublicKey is the *client* half
    // on a native inbound, so it is only a fallback externally.
    let mut server_key = get(&["publicKey", "public-key"]);
    if server_key.is_empty() && external {
        server_key = get(&["peerPublicKey"]);
    }
    if client_key.is_empty() || server_key.is_empty() {
        return String::new();
    }
    // On an external node the stored `address` list is the client
    // interface address, not the server tunnel address wg_fields
    // reads it as: move it to peerAddress (when no peer address is
    // stored) and drop the server-side spelling, so the unified
    // reader sees native semantics and no server==client collision.
    let mut settings = node.settings.clone();
    if external {
        if let Some(obj) = settings.as_object_mut() {
            let has_peer_address = WG_PEER_ADDRESS_KEYS
                .iter()
                .any(|key| obj.get(*key).is_some_and(|v| !v.is_null()));
            let stored_address = WG_ADDRESS_KEYS
                .iter()
                .find_map(|key| obj.get(*key).cloned());
            for key in WG_ADDRESS_KEYS {
                obj.remove(*key);
            }
            if !has_peer_address {
                if let Some(address) = stored_address {
                    obj.insert("peerAddress".into(), address);
                }
            }
        }
    }
    let Ok(wg) = wg_fields(&settings) else {
        return String::new();
    };
    let endpoint = if node.server.contains(':') && !node.server.starts_with('[') {
        format!("[{}]:{}", node.server, node.port)
    } else {
        format!("{}:{}", node.server, node.port)
    };
    let mut conf = format!(
        "[Interface]\nPrivateKey = {client_key}\nAddress = {}\n",
        wg.client_address.join(", ")
    );
    if !wg.dns.is_empty() {
        conf.push_str(&format!("DNS = {}\n", wg.dns.join(", ")));
    }
    if let Some(mtu) = wg.mtu {
        conf.push_str(&format!("MTU = {mtu}\n"));
    }
    conf.push_str(&format!("\n[Peer]\nPublicKey = {server_key}\n"));
    if let Some(psk) = &wg.pre_shared_key {
        conf.push_str(&format!("PresharedKey = {psk}\n"));
    }
    conf.push_str(&format!(
        "Endpoint = {endpoint}\nAllowedIPs = {}\n",
        wg.client_allowed_ips.join(", ")
    ));
    if let Some(keepalive) = wg.keepalive {
        conf.push_str(&format!("PersistentKeepalive = {keepalive}\n"));
    }
    conf
}

/// Total warnings a collapsed list represents (`×N` entries
/// count N, not 1): the count fields and messages must agree
/// with the lists they summarize.
fn import_warning_total(warnings: &[String]) -> usize {
    crate::routes::subscription::import_warning_total(warnings)
}

pub async fn inbound_import(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let text = str_field(&req, &["text", "content", "links"]);
    let (parsed, mut skipped, mut degraded) = parse_import_text_report_split(&text);
    let parsed_total = parsed.len();
    // Same hard caps as a remote source (count, field sizes):
    // a manual paste previously inserted an unbounded number
    // of rows with unbounded JSON. Dropped/truncated nodes are
    // reported as skipped, never silently swallowed.
    let (parsed, sanitize_counts) =
        crate::routes::subscription::sanitize_manual_import_nodes(parsed);
    let dropped = sanitize_counts.total();
    if let Some(note) =
        sanitize_counts.note(parsed_total, parsed.len(), true, "单次上限")
    {
        // `×N` suffix: skippedCount expands collapses, so the
        // dropped nodes must ride the suffix or the count field
        // would report this summary as a single skip. Per-reason
        // counts (去重/无效/超上限); the cap figure appears only
        // when the cap actually dropped a node.
        if dropped > 1 {
            skipped.push(format!("[skipped] {note} ×{dropped}"));
        } else {
            skipped.push(format!("[skipped] {note}"));
        }
    }
    if parsed.is_empty() && !degraded.is_empty() {
        // Sanitize/cap dropped every parsed node: nothing was
        // imported, so degraded-but-imported notes are skips.
        for w in degraded.drain(..) {
            skipped.push(w.replacen("[degraded] ", "[skipped] ", 1));
        }
    }
    if parsed.is_empty() {
        // Surface why everything was skipped instead of a bare
        // "nothing recognized" the operator cannot act on.
        // Counts expand the importer's ×N collapses.
        if skipped.is_empty() && degraded.is_empty() {
            return err_msg("未识别到有效的代理节点");
        }
        let mut parts: Vec<String> = Vec::new();
        if !skipped.is_empty() {
            parts.push(format!(
                "{} 个跳过: {}",
                import_warning_total(&skipped),
                crate::routes::subscription::bound_import_warnings(&skipped).join("; ")
            ));
        }
        if !degraded.is_empty() {
            parts.push(format!(
                "{} 条降级提示: {}",
                import_warning_total(&degraded),
                crate::routes::subscription::bound_import_warnings(&degraded).join("; ")
            ));
        }
        return err_msg(format!(
            "未识别到有效的代理节点（{}）",
            parts.join("；")
        ));
    }
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let now = Utc::now().timestamp_millis();
    let relay_only = if bool_field(&req, &["relayOnly"], false) { 1 } else { 0 };
    let tags = req
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|t| t.as_str())
                .map(|t| t.trim())
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_else(|| str_field(&req, &["tags"]));
    // All-or-nothing: a DB failure mid-import must not report a
    // partial import as success (or a total failure as "skipped").
    let tx = match conn.transaction() {
        Ok(tx) => tx,
        Err(_) => return err_code(-2, "数据库错误：导入失败，未写入任何节点"),
    };
    let mut created = Vec::new();
    for node in parsed {
        let extra = json!({ "server": node.server });
        match tx.execute(
            "INSERT INTO node_inbound (kernel_id, node_id, name, protocol, listen, port, transport, security, settings, extra, share_host, enabled, external, relay_only, tags, created_time, updated_time)
             VALUES (0, 0, ?1, ?2, '::', ?3, ?4, ?5, ?6, ?7, ?8, 1, 1, ?9, ?10, ?11, ?11)",
            params![
                node.name,
                node.protocol,
                node.port as i64,
                node.transport.to_string(),
                node.security.to_string(),
                node.settings.to_string(),
                extra.to_string(),
                node.server,
                relay_only,
                tags,
                now,
            ],
        ) {
            Ok(1) => created.push(tx.last_insert_rowid()),
            _ => {
                return err_code(
                    -2,
                    "数据库错误：导入写入失败，已回滚，未写入任何节点",
                )
            }
        }
    }
    if tx.commit().is_err() {
        return err_code(-2, "数据库错误：导入提交失败，未写入任何节点");
    }
    // errors = actually skipped, warnings = degraded-but-imported;
    // mirroring one list into both double-counted every issue.
    // The *Count fields expand ×N collapses so a caller does
    // not have to re-parse the lists to count truthfully.
    let created_count = created.len();
    ok(json!({
        "created": created,
        "createdCount": created_count,
        "errors": crate::routes::subscription::bound_import_warnings(&skipped),
        "skippedCount": import_warning_total(&skipped),
        "warnings": crate::routes::subscription::bound_import_warnings(&degraded),
        "degradedCount": import_warning_total(&degraded),
        // False when sanitize dropped parsed nodes: a degraded
        // note may belong to a dropped node, not an imported one.
        "degradedAllImported": dropped == 0,
    }))
}

/// Parse the replacement link for an external-node edit: exactly
/// one usable node, or an error that says why without echoing
/// the link (share links carry credentials). Degraded notes
/// ride along so the caller can surface them.
fn parse_external_link_replacement(
    link: &str,
) -> Result<(ShareNode, Vec<String>), String> {
    let (parsed, skipped, degraded) = parse_import_text_report_split(link);
    if parsed.len() > 1 {
        return Err(format!(
            "替换链接解析出 {} 个节点，只能粘贴一个节点的分享链接，未保存",
            parsed.len()
        ));
    }
    let (mut kept, counts) =
        crate::routes::subscription::sanitize_manual_import_nodes(parsed);
    if kept.is_empty() {
        let skipped_total = import_warning_total(&skipped);
        return Err(if counts.invalid > 0 {
            "替换链接的节点无效（地址/端口或参数不合法），未保存".to_string()
        } else if skipped_total > 0 {
            format!(
                "替换链接未识别到有效的代理节点（{skipped_total} 条跳过），未保存"
            )
        } else {
            "替换链接未识别到有效的代理节点，未保存".to_string()
        });
    }
    Ok((kept.remove(0), degraded))
}

fn validate_external_host(host: &str) -> Result<String, &'static str> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.len() > 253
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("外部入站服务器地址不能为空或包含空白/控制字符");
    }
    let bare = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        if ip.is_unspecified() {
            return Err("外部入站服务器地址不能为空或通配地址（:: / 0.0.0.0）");
        }
        return Ok(trimmed.to_string());
    }
    if trimmed.contains(':')
        || !trimmed.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
    {
        return Err("外部入站服务器地址必须是合法 IP 或主机名");
    }
    Ok(trimmed.to_string())
}

pub async fn inbound_external_update(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let name = str_field(&req, &["name"]);
    let host = str_field(&req, &["host", "server", "shareHost"]);
    let port = i64_field(&req, &["port"], 0);
    let remark = str_field(&req, &["remark"]);
    let relay_only = if bool_field(&req, &["relayOnly"], false) { 1 } else { 0 };
    let tags = req
        .get("tags")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|t| t.as_str())
                .map(|t| t.trim())
                .filter(|t| !t.is_empty())
                .collect::<Vec<_>>()
                .join(",")
        })
        .unwrap_or_else(|| str_field(&req, &["tags"]));
    // A non-empty link really replaces the node's parameters:
    // parse it before any write and fail the whole save when it
    // does not yield exactly one usable node (the old handler
    // ignored `link` and reported success with old parameters).
    let link = str_field(&req, &["link"]);
    let replacement = if link.trim().is_empty() {
        None
    } else {
        match parse_external_link_replacement(link.trim()) {
            Ok(r) => Some(r),
            Err(e) => return err_msg(e),
        }
    };
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let now = Utc::now().timestamp_millis();
    let existing: Option<(String, String)> = match conn
        .query_row(
            "SELECT settings, COALESCE(extra, '{}') FROM node_inbound WHERE id = ?1 AND (COALESCE(external, 0) = 1 OR source_id > 0)",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
    {
        Ok(row) => row,
        Err(e) => return err_code(-2, format!("数据库错误: {e}")),
    };
    let Some((existing_settings, existing_extra)) = existing else {
        return err_msg("外部入站不存在，未保存");
    };
    let mut settings: Value = serde_json::from_str(&existing_settings).unwrap_or_else(|_| json!({}));
    if !settings.is_object() {
        return err_msg("外部入站 settings 不是对象，未保存");
    }
    let method = str_field(&req, &["method"]);
    let password = str_field(&req, &["password"]);
    if !method.is_empty() {
        settings["method"] = json!(method);
    }
    if !password.is_empty() {
        settings["password"] = json!(password);
    }
    // With a replacement link, endpoint/protocol/transport/
    // security/settings come from the link (the form's host/port
    // still hold the old values); the operator's name, remark,
    // relay flag and tags are kept. Without one, only the
    // form fields change, as before.
    let (eff_name, eff_host, eff_port, degraded_notes) = match &replacement {
        Some((node, degraded)) => {
            let valid_host = match validate_external_host(&node.server) {
                Ok(h) => h,
                Err(e) => return err_msg(e),
            };
            let p = node.port as i64;
            if !(1..=65535).contains(&p) {
                return err_msg("外部入站端口必须在 1-65535 之间");
            }
            (
                if name.trim().is_empty() { node.name.clone() } else { name.clone() },
                valid_host,
                p,
                degraded.clone(),
            )
        }
        None => {
            let valid_host = match validate_external_host(&host) {
                Ok(h) => h,
                Err(e) => return err_msg(e),
            };
            if !(1..=65535).contains(&port) {
                return err_msg("外部入站端口必须在 1-65535 之间");
            }
            (name.clone(), valid_host, port, Vec::new())
        }
    };
    let update_result = match &replacement {
        Some((node, _)) => {
            let mut extra: Value =
                serde_json::from_str(&existing_extra).unwrap_or_else(|_| json!({}));
            if !extra.is_object() {
                extra = json!({});
            }
            extra["server"] = json!(node.server);
            conn.execute(
                "UPDATE node_inbound SET name = ?1, share_host = ?2, port = ?3, remark = ?4, relay_only = ?5, protocol = ?6, transport = ?7, security = ?8, settings = ?9, extra = ?10, imported_name = ?11, tags = CASE WHEN ?12 != '' THEN ?12 ELSE tags END, updated_time = ?13
                 WHERE id = ?14 AND (COALESCE(external, 0) = 1 OR source_id > 0)",
                params![
                    eff_name, eff_host, eff_port, remark, relay_only,
                    node.protocol, node.transport.to_string(),
                    node.security.to_string(), node.settings.to_string(),
                    extra.to_string(), node.name, tags, now, id
                ],
            )
        }
        None => {
            let mut extra: Value =
                serde_json::from_str(&existing_extra).unwrap_or_else(|_| json!({}));
            if !extra.is_object() {
                extra = json!({});
            }
            extra["server"] = json!(eff_host);
            conn.execute(
                "UPDATE node_inbound SET name = ?1, share_host = ?2, port = ?3, remark = ?4, relay_only = ?5, settings = ?6, extra = ?7, tags = CASE WHEN ?8 != '' THEN ?8 ELSE tags END, updated_time = ?9
                 WHERE id = ?10 AND (COALESCE(external, 0) = 1 OR source_id > 0)",
                params![eff_name, eff_host, eff_port, remark, relay_only, settings.to_string(), extra.to_string(), tags, now, id],
            )
        }
    };
    match update_result {
        Ok(0) => return err_msg("外部入站不存在，未保存"),
        Ok(_) => {}
        Err(e) => return err_code(-2, format!("保存外部入站失败: {e}")),
    }
    drop(conn);
    // Endpoint/credential edits change what chain referencers
    // dial; a failed/offline referencer re-sync keeps the stale
    // outbound running and must surface as syncError.
    let ref_errors = sync_chain_referencers(&state, id).await;
    let mut sync_error = merge_sync_errors(None, ref_errors);
    if sync_error.is_some() && !degraded_notes.is_empty() {
        // Both facts ride the one syncError message.
        let base = sync_error.take().unwrap_or_default();
        sync_error = Some(format!(
            "{base}；替换链接另有 {} 条降级提示（参数被忽略或降级）",
            import_warning_total(&degraded_notes)
        ));
    }
    if sync_error.is_none() && !degraded_notes.is_empty() {
        // Replacement landed with degraded/ignored parameters:
        // say so instead of a plain success.
        return ok_with_warning(
            json!({
                "id": id,
                "warnings": crate::routes::subscription::bound_import_warnings(&degraded_notes),
                "degradedCount": import_warning_total(&degraded_notes),
                "degradedAllImported": true,
            }),
            Some(format!(
                "已保存，替换链接有 {} 条降级提示（参数被忽略或降级）",
                import_warning_total(&degraded_notes)
            )),
        );
    }
    ok_saved(id, sync_error)
}

/// UDP-only inbounds have no honest TCP connect probe from the
/// panel; they are reported skipped instead of fake-failing.
fn inbound_probe_skipped(protocol: &str, transport_json: &str) -> bool {
    if matches!(protocol, "hysteria2" | "tuic" | "wireguard") {
        return true;
    }
    serde_json::from_str::<Value>(transport_json)
        .ok()
        .and_then(|v| {
            v.get("type")
                .and_then(|t| t.as_str())
                .map(|t| t.eq_ignore_ascii_case("udp"))
        })
        .unwrap_or(false)
}

/// Panel-side TCP reachability probe for inbounds (the Dashboard
/// "节点连不上"口径: from the panel server). Results persist in
/// inbound_probe_result so inbound_list / Dashboard show the last
/// check without a manual probe, across panel restarts.
/// One probe round covers at most this many inbounds (the
/// empty-ids round already limited itself to 200; an explicit
/// ids list was unbounded — 10k ids at 20-way concurrency and
/// up to 7 s each (DNS + connect) pinned the request for the
/// better part of an hour and spawned 10k tasks).
const MAX_PROBE_IDS: usize = 200;

/// Dedupe + cap a requested probe id list. Returns
/// (to_probe, over_cap): over-cap ids are reported per-id as
/// skipped, never silently dropped.
fn cap_probe_ids(ids: &[i64]) -> (Vec<i64>, Vec<i64>) {
    let mut seen = HashSet::new();
    let mut to_probe = Vec::new();
    let mut over_cap = Vec::new();
    for id in ids {
        if seen.insert(*id) {
            if to_probe.len() < MAX_PROBE_IDS {
                to_probe.push(*id);
            } else {
                over_cap.push(*id);
            }
        }
    }
    (to_probe, over_cap)
}

pub(crate) async fn probe_and_store_inbounds(
    state: &AppState,
    ids: &[i64],
) -> (serde_json::Map<String, Value>, Option<String>) {
    let (probe_ids, over_cap_ids) = cap_probe_ids(ids);
    let ids = &probe_ids[..];
    // (id, host, port, protocol, transport)
    let mut load_error: Option<String> = None;
    let targets: Vec<(i64, String, i64, String, String)> = if let Ok(conn) = state.db.get() {
        let base = "SELECT ib.id,
                           COALESCE(NULLIF(ib.share_host, ''), NULLIF(n.server_ip_v4, ''), n.server_ip, ''),
                           CASE WHEN ib.mux_port > 0 THEN ib.mux_port
                                WHEN ib.share_port > 0 THEN ib.share_port
                                ELSE ib.port END,
                           ib.protocol, ib.transport
                    FROM node_inbound ib LEFT JOIN node n ON n.id = ib.node_id
                    WHERE ib.enabled = 1";
        if ids.is_empty() {
            match conn.prepare(&format!("{base} ORDER BY ib.id ASC LIMIT 200")) {
                Ok(mut stmt) => match stmt.query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                }) {
                    Ok(rows) => match rows.collect::<Result<Vec<_>, _>>() {
                        Ok(rows) => rows,
                        Err(e) => {
                            load_error = Some(format!("读取待探测入站失败: {e}"));
                            Vec::new()
                        }
                    },
                    Err(e) => {
                        load_error = Some(format!("读取待探测入站失败: {e}"));
                        Vec::new()
                    }
                },
                Err(e) => {
                    load_error = Some(format!("读取待探测入站失败: {e}"));
                    Vec::new()
                }
            }
        } else {
            ids.iter()
                .filter_map(|id| {
                    conn.query_row(
                        &format!("{base} AND ib.id = ?1"),
                        params![id],
                        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                    )
                    .ok()
                })
                .collect()
        }
    } else {
        load_error = Some("数据库错误，未探测任何入站".to_string());
        Vec::new()
    };

    let checked_at = Utc::now().timestamp_millis();
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(20));
    let mut join = tokio::task::JoinSet::new();
    for (id, host, port, protocol, transport) in targets {
        let sem = semaphore.clone();
        join.spawn(async move {
            let _permit = sem.acquire_owned().await;
            if inbound_probe_skipped(&protocol, &transport) {
                return (
                    id,
                    json!({
                        "ok": false, "skipped": true, "checkedAt": checked_at,
                        "error": "UDP 协议无 TCP 探测",
                    }),
                );
            }
            if host.trim().is_empty() || !(1..=65535).contains(&port) {
                return (
                    id,
                    json!({
                        "ok": false, "skipped": true, "checkedAt": checked_at,
                        "error": "缺少可探测地址或端口",
                    }),
                );
            }
            let start = std::time::Instant::now();
            let (ok_conn, error) = match resolve_public_host_port(host.trim(), port as u16).await {
                Ok(addr) => match tokio::time::timeout(
                    Duration::from_secs(3),
                    tokio::net::TcpStream::connect(addr),
                )
                .await
                {
                    Ok(Ok(_)) => (true, String::new()),
                    Ok(Err(e)) => (false, e.to_string()),
                    Err(_) => (false, "连接超时".to_string()),
                },
                Err(e) => (false, e),
            };
            let ms = (start.elapsed().as_secs_f64() * 1000.0).round();
            (
                id,
                json!({
                    "ok": ok_conn, "skipped": false, "latencyMs": ms,
                    "error": error, "checkedAt": checked_at,
                }),
            )
        });
    }
    let mut out = serde_json::Map::new();
    while let Some(joined) = join.join_next().await {
        if let Ok((id, probe)) = joined {
            out.insert(id.to_string(), probe);
        }
    }
    // Requested ids that produced no probe (missing/disabled)
    // are named per-id instead of vanishing from the result.
    for id in ids {
        out.entry(id.to_string()).or_insert_with(|| {
            json!({
                "ok": false, "skipped": true, "checkedAt": checked_at,
                "error": "入站不存在或已停用，未探测",
            })
        });
    }
    for id in &over_cap_ids {
        out.entry(id.to_string()).or_insert_with(|| {
            json!({
                "ok": false, "skipped": true, "checkedAt": checked_at,
                "error": format!("超出单次探测上限 {MAX_PROBE_IDS} 个，未探测"),
            })
        });
    }
    let mut store_error: Option<String> = load_error;
    match state.db.get() {
        Ok(conn) => {
            for (id, probe) in &out {
                // Over-cap placeholders were not probed; storing
                // them would clobber the last real result.
                if id.parse::<i64>().is_ok_and(|n| over_cap_ids.contains(&n)) {
                    continue;
                }
                if let Err(e) = conn.execute(
                "INSERT INTO inbound_probe_result
                    (inbound_id, ok, skipped, latency_ms, loss_pct, error, checked_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(inbound_id) DO UPDATE SET
                    ok = excluded.ok, skipped = excluded.skipped,
                    latency_ms = excluded.latency_ms, loss_pct = excluded.loss_pct,
                    error = excluded.error, checked_at = excluded.checked_at",
                params![
                    id.parse::<i64>().unwrap_or(0),
                    if probe["ok"].as_bool().unwrap_or(false) { 1 } else { 0 },
                    if probe["skipped"].as_bool().unwrap_or(false) { 1 } else { 0 },
                    probe["latencyMs"].as_f64(),
                    probe["lossPct"].as_f64(),
                    probe["error"].as_str().unwrap_or(""),
                    checked_at,
                ],
                ) {
                    store_error = Some(format!("探测结果落库失败: {e}"));
                }
            }
        }
        Err(e) => {
            store_error = Some(format!("探测结果落库失败: 数据库错误 {e}"));
        }
    }
    (out, store_error)
}

static LAST_INBOUND_PROBE_ROUND_MS: std::sync::atomic::AtomicI64 =
    std::sync::atomic::AtomicI64::new(0);

/// Periodic inbound probe for Dashboard freshness (every ~3min,
/// claimed from the minute tick in jobs.rs).
pub(crate) async fn probe_inbounds_periodic(state: &AppState) {
    let now = Utc::now().timestamp_millis();
    let prev = LAST_INBOUND_PROBE_ROUND_MS.load(std::sync::atomic::Ordering::SeqCst);
    if prev != 0 && now - prev < 180_000 {
        return;
    }
    if LAST_INBOUND_PROBE_ROUND_MS
        .compare_exchange(
            prev,
            now,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        )
        .is_err()
    {
        return;
    }
    let (_probes, store_error) = probe_and_store_inbounds(state, &[]).await;
    if let Some(e) = store_error {
        tracing::warn!(error = %e, "periodic inbound probe store failed");
    }
}

pub async fn inbound_probe(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let (probes, store_error) = probe_and_store_inbounds(&state, &ids).await;
    // Warning rides msg only: a "warning" entry inside the probe
    // map would be counted as a probe result by the frontend.
    let mut resp = ok_with_warning(Value::Object(probes), store_error);
    if let Some(obj) = resp.0.data.as_mut().and_then(|d| d.as_object_mut()) {
        obj.remove("warning");
    }
    resp
}

pub async fn inbound_sub_info(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let reset = bool_field(&req, &["reset"], false);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let mut token = crate::master_key::get_secret_config(&state.master_key, &state.jwt_secret, &conn, "global_sub_token").unwrap_or_default();
    if reset {
        // Resetting only the token left previously distributed global
        // client configurations working; rotate the credential too
        // and push it to kernels. Every write is confirmed before
        // returning: an unpersisted token/credential handed back as
        // the new one would strand subscribers on a dead link while
        // the old credential keeps working.
        if let Err(e) = rotate_client_credential(&conn, "global") {
            return err_code(-2, format!("重置全局订阅失败，凭据未轮换: {e}"));
        }
        token = Uuid::new_v4().simple().to_string();
        let enc = match state
            .master_key
            .encrypt_config_value("global_sub_token", &token)
        {
            Ok(enc) => enc,
            Err(e) => {
                return err_code(-2, format!("重置全局订阅失败，token 加密失败: {e}"));
            }
        };
        if let Err(e) = crate::db::set_config_value(&conn, "global_sub_token", &enc) {
            return err_code(-2, format!("重置全局订阅失败，token 未落库: {e}"));
        }
        if crate::master_key::get_secret_config(
            &state.master_key,
            &state.jwt_secret,
            &conn,
            "global_sub_token",
        )
        .as_deref()
            != Some(token.as_str())
        {
            return err_code(-2, "重置全局订阅失败，token 写后校验未确认落库");
        }
        if let Some(Extension(u)) = &auth {
            crate::db::record_audit(&conn, u.user_id, &u.username, "global_subscription.reset", "", "");
        }
        drop(conn);
        let sync_error = if sync_all_kernels(&state).await {
            None
        } else {
            Some("部分内核同步失败，旧全局凭据在未同步节点上仍可用".to_string())
        };
        return ok_with_sync_error(
            json!({
                "token": token,
                "path": format!("/api/v1/open_api/sub/{token}"),
            }),
            sync_error,
        );
    }
    if token.is_empty() {
        token = Uuid::new_v4().simple().to_string();
        let enc = match state
            .master_key
            .encrypt_config_value("global_sub_token", &token)
        {
            Ok(enc) => enc,
            Err(e) => return err_code(-2, format!("生成全局订阅 token 失败: {e}")),
        };
        if let Err(e) = crate::db::set_config_value(&conn, "global_sub_token", &enc) {
            return err_code(-2, format!("生成全局订阅 token 失败，未落库: {e}"));
        }
        if crate::master_key::get_secret_config(
            &state.master_key,
            &state.jwt_secret,
            &conn,
            "global_sub_token",
        )
        .as_deref()
            != Some(token.as_str())
        {
            return err_code(-2, "生成全局订阅 token 失败，写后校验未确认落库");
        }
    }
    ok(json!({
        "token": token,
        "path": format!("/api/v1/open_api/sub/{token}"),
    }))
}


/// Rotate the admin or global client credential (uuid+password)
/// rendered into every local inbound, then sync kernels. This is the
/// revocation path for previously distributed admin/global configs.
pub async fn credential_rotate(
    State(state): State<AppState>,
    auth: Option<Extension<AuthUser>>,
    Json(req): Json<Value>,
) -> ApiResult {
    let target = str_field(&req, &["target"]);
    let prefix = match target.as_str() {
        "admin" => "admin",
        "global" => "global",
        _ => return err_msg("target 必须是 admin 或 global"),
    };
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    // Write-confirmed rotation, then await delivery: reporting
    // rotated while the write or the kernel sync silently
    // failed would leave the old credential working under a
    // false sense of revocation.
    if let Err(e) = rotate_client_credential(&conn, prefix) {
        return err_code(-2, format!("凭据轮换失败，未轮换: {e}"));
    }
    if let Some(Extension(u)) = &auth {
        crate::db::record_audit(&conn, u.user_id, &u.username, "credential.rotate", "", prefix);
    }
    drop(conn);
    let sync_error = if sync_all_kernels(&state).await {
        None
    } else {
        Some("部分内核同步失败，旧凭据在未同步节点上仍可用".to_string())
    };
    ok_with_sync_error(
        json!({ "target": prefix, "rotated": true }),
        sync_error,
    )
}

/// One leg of a relay line to probe on demand.
struct RelayHopTarget {
    from_node_id: i64,
    from_name: String,
    to_name: String,
    host: String,
    port: u16,
}

/// Everything a relay probe needs, collected synchronously so no
/// pooled connection is held across the network probes.
struct RelayProbePlan {
    entry_node_id: i64,
    entry_name: String,
    hops: Vec<RelayHopTarget>,
    /// (name, pinned, latest entry test-point sample)
    points: Vec<(String, bool, Option<(f64, f64, bool, i64)>)>,
}

/// Split `host:port` / `[v6]:port` / bare host. Port defaults to 443.
fn parse_host_port(addr: &str) -> (String, u16) {
    let a = addr.trim();
    if let Some(rest) = a.strip_prefix('[') {
        if let Some((host, port)) = rest.split_once("]:") {
            return (host.to_string(), port.parse().unwrap_or(443));
        }
        return (a.trim_matches(['[', ']']).to_string(), 443);
    }
    match a.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => {
            (host.to_string(), port.parse().unwrap_or(443))
        }
        _ => (a.to_string(), 443),
    }
}

fn relay_probe_plan(
    state: &AppState,
    conn: &rusqlite::Connection,
    tunnel_id: i64,
    forward_id: i64,
    entry_node_id: i64,
) -> RelayProbePlan {
    let hops = load_tunnel_hops(conn, tunnel_id);
    let entry_name = hops
        .first()
        .map(|h| h.node_name.clone())
        .unwrap_or_else(|| format!("#{entry_node_id}"));
    // Allocated forward port per hop index; the probe target port
    // for hop i+1 is its allocated port.
    let mut ports: HashMap<i64, i64> = HashMap::new();
    if let Ok(mut stmt) =
        conn.prepare("SELECT hop_index, port FROM forward_port WHERE forward_id = ?1")
    {
        if let Ok(rows) = stmt.query_map(params![forward_id], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
        }) {
            for (idx, port) in rows.flatten() {
                ports.insert(idx, port);
            }
        }
    }
    let mut targets: Vec<RelayHopTarget> = Vec::new();
    for (i, pair) in hops.windows(2).enumerate() {
        let (from, to) = (&pair[0], &pair[1]);
        if from.node_id == to.node_id {
            continue;
        }
        if from.external {
            if from.probe_port > 0 && !from.connect_ip.trim().is_empty() {
                targets.push(RelayHopTarget {
                    from_node_id: to.node_id,
                    from_name: to.node_name.clone(),
                    to_name: format!("{}（外部入口反测）", from.node_name),
                    host: from.connect_ip.clone(),
                    port: from.probe_port,
                });
            }
            continue;
        }
        let port = ports.get(&((i + 1) as i64)).copied().unwrap_or(0);
        targets.push(RelayHopTarget {
            from_node_id: from.node_id,
            from_name: from.node_name.clone(),
            to_name: to.node_name.clone(),
            host: to.connect_ip.clone(),
            port: if port > 0 && port <= 65535 {
                port as u16
            } else {
                443
            },
        });
    }
    // Final leg: last hop -> landing target (first of a multi-target
    // forward). The landing display name is the forward rule name
    // when set, never the remote address itself.
    let forward_row: Option<(String, String)> = conn
        .query_row(
            "SELECT COALESCE(name, ''), COALESCE(remote_addr, '') FROM forward WHERE id = ?1",
            params![forward_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .ok()
        .flatten();
    if let (Some(last), Some((fname, remote))) = (hops.last(), forward_row) {
        let first = remote
            .split([',', '\n', ';'])
            .map(str::trim)
            .find(|t| !t.is_empty())
            .unwrap_or(remote.as_str());
        let (host, port) = parse_host_port(first);
        let to_name = if !fname.trim().is_empty() && fname.trim() != remote.trim() {
            fname.trim().to_string()
        } else {
            "落地".to_string()
        };
        targets.push(RelayHopTarget {
            from_node_id: last.node_id,
            from_name: last.node_name.clone(),
            to_name,
            host,
            port,
        });
    }
    // Reference points from the entry node's configured probe points.
    let mut points = Vec::new();
    if entry_node_id > 0 {
        if let Some(targets_cfg) = configured_probe_points(state, entry_node_id) {
            for t in targets_cfg {
                if t.name.is_empty() {
                    continue;
                }
                // Latest sample by point identity; legacy NULL rows
                // match by name.
                let row: Option<(f64, f64, bool, i64)> = conn
                    .query_row(
                        "SELECT latency_ms, loss_pct, ok, checked_at
                         FROM node_latency_history
                         WHERE node_id = ?1
                           AND (point_id = ?2 OR (point_id IS NULL AND point_name = ?3))
                         ORDER BY checked_at DESC LIMIT 1",
                        params![entry_node_id, t.id, t.name],
                        |r| {
                            Ok((
                                r.get(0)?,
                                r.get(1)?,
                                r.get::<_, i32>(2)? != 0,
                                r.get(3)?,
                            ))
                        },
                    )
                    .optional()
                    .ok()
                    .flatten();
                points.push((t.name.clone(), false, row));
            }
        }
    }
    RelayProbePlan {
        entry_node_id,
        entry_name,
        hops: targets,
        points,
    }
}

/// Relay-line latency measured on demand: each leg is TcpPinged
/// from its from-node agent right now (no background segment
/// sampling); per-reference-point estimates add the entry node's
/// latest latency-test-point sample. Without configured points
/// the single point is the path itself ("中转路径").
async fn relay_latency_probe(state: &AppState, plan: RelayProbePlan) -> Value {
    let now = Utc::now().timestamp_millis();
    let mut hops = Vec::new();
    let mut path_ms = 0.0;
    let mut survive = 1.0f64;
    let mut path_ok = !plan.hops.is_empty();
    for hop in &plan.hops {
        let (ok, lat, loss, error) = if hop.host.trim().is_empty() {
            (false, None, None, json!("缺少连接地址"))
        } else if !state.ws.is_node_online(hop.from_node_id).await {
            (false, None, None, json!("探测服务器离线"))
        } else {
            match state
                .ws
                .send_command(
                    hop.from_node_id,
                    "TcpPing",
                    json!({ "ip": hop.host, "port": hop.port, "count": 3, "timeout": 3000, "allowPrivate": true }),
                    Duration::from_secs(10),
                )
                .await
            {
                Ok(r) if r.success => {
                    let d = r.data.unwrap_or_else(|| json!({}));
                    let ok = d.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
                    let ms = d.get("averageTime").and_then(|v| v.as_f64()).unwrap_or(0.0);
                    let loss = d.get("packetLoss").and_then(|v| v.as_f64()).unwrap_or(100.0);
                    if ok {
                        (true, Some(ms), Some(loss), Value::Null)
                    } else {
                        (false, None, Some(loss), json!("分段探测失败"))
                    }
                }
                _ => (false, None, None, json!("分段探测失败")),
            }
        };
        if ok {
            path_ms += lat.unwrap_or(0.0);
            survive *= 1.0 - loss.unwrap_or(0.0).clamp(0.0, 100.0) / 100.0;
        } else {
            path_ok = false;
        }
        hops.push(json!({
            "from": hop.from_name,
            "to": hop.to_name,
            "ok": ok,
            "latencyMs": lat,
            "lossPct": loss,
            "error": error,
        }));
    }
    let path_loss = (1.0 - survive) * 100.0;
    let mut points = Vec::new();
    for (name, pinned, row) in &plan.points {
        match row {
            Some((lat, loss, true, _)) if path_ok => {
                points.push(json!({
                    "name": name, "pinned": pinned, "ok": true,
                    "latencyMs": lat + path_ms,
                    "lossPct": (1.0 - (1.0 - loss.clamp(0.0, 100.0) / 100.0)
                        * (1.0 - path_loss / 100.0)) * 100.0,
                }));
            }
            Some((_, loss, _, _)) => {
                points.push(json!({
                    "name": name, "pinned": pinned, "ok": false,
                    "lossPct": loss,
                    "error": if path_ok { "入口测试点探测失败" } else { "中转路径不通" },
                }));
            }
            None => points.push(json!({
                "name": name, "pinned": pinned, "ok": false,
                "error": "暂无入口测试点采样",
            })),
        }
    }
    if points.is_empty() {
        points.push(json!({
            "name": "中转路径", "pinned": true, "ok": path_ok,
            "latencyMs": if path_ok { json!(path_ms) } else { Value::Null },
            "lossPct": if path_ok { json!(path_loss) } else { Value::Null },
            "error": if path_ok { Value::Null } else { json!("中转路径不通") },
        }));
    }
    json!({
        "ok": path_ok,
        "skipped": false,
        "latencyMs": if path_ok { json!(path_ms) } else { Value::Null },
        "pathMs": if path_ok { json!(path_ms) } else { Value::Null },
        "lossPct": if path_ok { json!(path_loss) } else { Value::Null },
        "error": if path_ok { Value::Null } else { json!("中转路径不通") },
        "checkedAt": now,
        "entry": if plan.entry_node_id > 0 { json!(plan.entry_name) } else { Value::Null },
        "entryNodeId": plan.entry_node_id,
        "hops": hops,
        "points": points,
    })
}

pub async fn inbound_relay_list(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let inbound_id = i64_field(&req, &["inboundId"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let base_sql = "
        SELECT r.id, r.inbound_id, r.forward_id, r.name, r.share_host, r.managed, r.created_time,
               f.id, COALESCE(f.name, ''), COALESCE(f.status, 0), COALESCE(f.tunnel_id, 0),
               COALESCE(t.name, ''), COALESCE(f.remote_addr, ''),
               COALESCE(fp.port, 0), COALESCE(n.server_ip, ''), COALESCE(n.server_ip_v4, ''),
               COALESCE(t.type, 1), COALESCE(fp.node_id, 0),
               COALESCE(n.forward_mode, 'agent'), COALESCE(fp.target_addr, ''),
               COALESCE(r.direct_inbound, 0)
        FROM node_inbound_relay r
        LEFT JOIN forward f ON f.id = r.forward_id
        LEFT JOIN tunnel t ON t.id = f.tunnel_id
        LEFT JOIN forward_port fp ON fp.forward_id = r.forward_id AND fp.hop_index = 0
        LEFT JOIN node n ON n.id = fp.node_id";
    let sql = if inbound_id > 0 {
        format!("{base_sql} WHERE r.inbound_id = ?1 ORDER BY r.id ASC")
    } else {
        format!("{base_sql} ORDER BY r.id ASC")
    };
    let Ok(mut stmt) = conn.prepare(&sql) else {
        return err_code(-2, "查询中转失败");
    };
    let mapper = |r: &rusqlite::Row<'_>| {
        let share_host: String = r.get(4)?;
        let fwd_row_id: Option<i64> = r.get(7)?;
        let port: i64 = r.get(13)?;
        let server_ip: String = r.get(14)?;
        let server_ip_v4: String = r.get(15)?;
        let tunnel_type: i32 = r.get(16)?;
        let entry_external = r.get::<_, String>(18)? == "external";
        let external_target: String = if entry_external {
            r.get::<_, String>(19)?
        } else {
            String::new()
        };
        let host = if !share_host.trim().is_empty() {
            share_host.trim().to_string()
        } else if !server_ip_v4.trim().is_empty() {
            server_ip_v4.trim().to_string()
        } else {
            server_ip.trim().to_string()
        };
        let entries = if !host.is_empty() && port > 0 {
            vec![json!({ "Host": host, "Port": port })]
        } else {
            Vec::new()
        };
        Ok(json!({
            "id": r.get::<_, i64>(0)?,
            "inboundId": r.get::<_, i64>(1)?,
            "forwardId": r.get::<_, i64>(2)?,
            "name": r.get::<_, String>(3)?,
            "shareHost": share_host,
            "managed": r.get::<_, i32>(5)? != 0,
            "mode": if tunnel_type == 2 { "tunnel" } else { "port" },
            "forwardName": r.get::<_, String>(8)?,
            "forwardStatus": r.get::<_, i32>(9)?,
            "forwardExists": fwd_row_id.is_some(),
            "tunnelId": r.get::<_, i64>(10)?,
            "tunnelName": r.get::<_, String>(11)?,
            "remoteAddr": r.get::<_, String>(12)?,
            "entries": entries,
            "createdTime": r.get::<_, i64>(6)?,
            "entryNodeId": r.get::<_, i64>(17)?,
            "entryExternal": entry_external,
            "externalTarget": external_target,
            "directInbound": r.get::<_, i64>(20)? != 0,
        }))
    };
    let mut list: Vec<Value> = if inbound_id > 0 {
        stmt.query_map(params![inbound_id], mapper)
            .ok()
            .map(|it| it.flatten().collect())
            .unwrap_or_default()
    } else {
        stmt.query_map([], mapper)
            .ok()
            .map(|it| it.flatten().collect())
            .unwrap_or_default()
    };
    drop(stmt);
    // Relay latency is measured on demand (inbound_relay_probe);
    // the list carries a skipped placeholder with checkedAt 0 so a
    // fresh probe result is never overwritten by a list refresh.
    for item in &mut list {
        let tunnel_id = item["tunnelId"].as_i64().unwrap_or(0);
        let forward_id = item["forwardId"].as_i64().unwrap_or(0);
        let entry_node_id = item["entryNodeId"].as_i64().unwrap_or(0);
        if tunnel_id > 0 && forward_id > 0 {
            if let Some(obj) = item.as_object_mut() {
                obj.insert(
                    "latency".into(),
                    json!({
                        "ok": false,
                        "skipped": true,
                        "checkedAt": 0,
                        "entryNodeId": entry_node_id,
                        "hops": [],
                        "points": [],
                    }),
                );
            }
        }
    }
    ok(json!(list))
}

pub async fn inbound_relay_create(
    State(state): State<AppState>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<Value>,
) -> ApiResult {
    let inbound_id = i64_field(&req, &["inboundId"], 0);
    let mut forward_id = i64_field(&req, &["forwardId"], 0);
    let tunnel_id = i64_field(&req, &["tunnelId"], 0);
    let requested_port = i64_field(&req, &["inPort"], 0);
    let requested_next_hop_port = i64_field(&req, &["nextHopPort", "next_hop_port"], 0);
    let direct_inbound_req = bool_field(&req, &["directInbound", "direct_inbound"], false);
    let name = str_field(&req, &["name"]);
    let share_host = str_field(&req, &["shareHost"]);
    if inbound_id <= 0 {
        return err_msg("入站ID无效");
    }
    if !(0..=65535).contains(&requested_next_hop_port) {
        return err_msg("下一跳端口必须在 1-65535 之间（留空自动分配）");
    }

    let (relay_id, forward_id, created_ports, sync_nids) = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let now = Utc::now().timestamp_millis();
        let mut sync_nids = Vec::new();
        let (managed, direct_inbound_flag) = if forward_id <= 0 && tunnel_id > 0 {
            let ib_target: Option<(i64, String, String, i64, String)> = tx
                .query_row(
                    "SELECT ib.node_id, COALESCE(ib.listen, ''), COALESCE(NULLIF(ib.share_host, ''), NULLIF(n.server_ip_v4, ''), n.server_ip, ''), ib.port, ib.name
                     FROM node_inbound ib LEFT JOIN node n ON n.id = ib.node_id WHERE ib.id = ?1",
                    params![inbound_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()
                .ok()
                .flatten();
            let Some((ib_node_id, ib_listen, ib_host, ib_port, ib_name)) = ib_target.filter(|(_, _, h, p, _)| !h.trim().is_empty() && *p > 0) else {
                return err_msg("入站缺少可用的落地点地址或端口");
            };
            let hops = load_tunnel_hops(&tx, tunnel_id);
            if hops.is_empty() {
                return err_msg("隧道缺少入口服务器配置");
            }
            let same_exit = hops.last().is_some_and(|h| h.node_id == ib_node_id);
            let is_loopback = ib_listen == "::1" || ib_listen.starts_with("127.");
            if direct_inbound_req {
                if !(hops.len() == 2 && hops[0].external && same_exit) {
                    return err_msg("仅「外部入口 → 入站所在节点」两跳隧道支持直连入站端口");
                }
                if is_loopback {
                    return err_msg("该入站仅监听本机回环地址，外部入口无法直连，请关闭「直连入站端口」或将入站监听改为 ::");
                }
            }
            let target_host = if same_exit && is_loopback {
                if ib_listen == "::1" { "::1".to_string() } else { "127.0.0.1".to_string() }
            } else {
                ib_host
            };
            let remote_addr = if target_host.contains(':') && !target_host.starts_with('[') {
                format!("[{target_host}]:{ib_port}")
            } else {
                format!("{target_host}:{ib_port}")
            };
            let fwd_name = if name.is_empty() {
                format!("relay-{ib_name}")
            } else {
                name.clone()
            };
            let inx: i64 = tx
                .query_row("SELECT COALESCE(MAX(inx), -1) + 1 FROM forward", [], |r| r.get(0))
                .unwrap_or(0);
            if let Err(e) = tx.execute(
                "INSERT INTO forward (user_id, user_name, name, tunnel_id, remote_addr, strategy, created_time, updated_time, status, inx)
                 VALUES (?1, ?2, ?3, ?4, ?5, 'fifo', ?6, ?6, 1, ?7)",
                params![auth.user_id, auth.username, fwd_name, tunnel_id, remote_addr, now, inx],
            ) {
                return err_code(-2, format!("创建中转转发失败: {e}"));
            }
            forward_id = tx.last_insert_rowid();
            let direct_port = if direct_inbound_req {
                u16::try_from(ib_port).ok()
            } else {
                None
            };
            let (_, nodes) = match crate::routes::forward::rebuild_forward_ports_opts(
                &tx,
                forward_id,
                tunnel_id,
                requested_port,
                requested_next_hop_port,
                "",
                direct_port,
            ) {
                Ok(v) => v,
                Err(e) => return err_msg(e),
            };
            sync_nids = nodes;
            (1i32, if direct_inbound_req { 1i32 } else { 0i32 })
        } else {
            if forward_id <= 0 {
                return err_msg("请选择转发或隧道");
            }
            (0i32, 0i32)
        };

        if let Err(e) = tx.execute(
            "INSERT INTO node_inbound_relay (inbound_id, forward_id, name, share_host, managed, direct_inbound, created_time) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![inbound_id, forward_id, name, share_host, managed, direct_inbound_flag, now],
        ) {
            return err_code(-2, format!("创建入站中转失败: {e}"));
        }
        let rid = tx.last_insert_rowid();
        let created_ports = if managed == 1 {
            match crate::routes::forward::load_agent_forward_ports(&tx, forward_id) {
                Ok(v) => v,
                Err(e) => return err_code(-2, e),
            }
        } else {
            Vec::new()
        };
        if tx.commit().is_err() {
            return err_code(-2, "提交入站中转失败");
        }
        (rid, forward_id, created_ports, sync_nids)
    };

    let mut sync_errors: Vec<String> = Vec::new();
    for (nid, port) in created_ports {
        if let Err(e) =
            crate::nft_sync::unblock_forward_port_or_queue(&state, forward_id, nid, port).await
        {
            sync_errors.push(format!("节点 {nid} 端口 {port} 解封/入队失败: {e}"));
        }
    }
    for nid in sync_nids {
        if nid <= 0 || is_external_node(&state, nid) {
            continue;
        }
        if !state.ws.is_node_online(nid).await {
            sync_errors.push(format!(
                "节点 {nid} 离线，中继转发规则未下发（节点仍运行旧规则）"
            ));
        } else if let Err(e) = sync_node_nft_forwards(&state, nid).await {
            sync_errors.push(format!("中继转发规则下发失败: {e}"));
        }
    }
    ok_with_sync_error(
        json!({ "id": relay_id }),
        merge_sync_errors(None, sync_errors),
    )
}

pub async fn inbound_relay_update(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    if id <= 0 {
        return err_msg("中转 ID 不能为空，未保存");
    }
    let name = str_field(&req, &["name"]);
    let share_host = str_field(&req, &["shareHost"]);
    let Ok(mut conn) = state.db.get() else {
        return err_code(-2, "数据库错误，中转未保存");
    };
    let result = (|| -> Result<(), String> {
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("数据库事务开启失败，中转未保存: {e}"))?;
        let now = Utc::now().timestamp_millis();
        match tx.execute(
            "UPDATE node_inbound_relay SET name = ?1, share_host = ?2 WHERE id = ?3",
            params![name, share_host, id],
        ) {
            Ok(1) => {}
            Ok(_) => return Err("中转不存在，未保存".to_string()),
            Err(e) => return Err(format!("保存中转失败，未保存: {e}")),
        }
        if !name.is_empty() {
            tx.execute(
                "UPDATE forward SET name = ?1, updated_time = ?2 WHERE id = (SELECT forward_id FROM node_inbound_relay WHERE id = ?3 AND managed = 1)",
                params![name, now, id],
            )
            .map_err(|e| format!("保存中转转发名称失败，已回滚: {e}"))?;
        }
        tx.commit()
            .map_err(|e| format!("提交中转保存失败: {e}"))
    })();
    match result {
        Ok(()) => ok_empty(),
        Err(e) => err_code(-2, e),
    }
}

pub async fn inbound_relay_delete(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let id = i64_field(&req, &["id"], 0);
    let sync_nids: Vec<i64> = {
        let Ok(mut conn) = state.db.get() else {
            return err_code(-2, "数据库错误");
        };
        let tx = match conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate) {
            Ok(t) => t,
            Err(_) => return err_code(-2, "数据库事务开启失败"),
        };
        let info: Option<(i64, i32)> = match tx
            .query_row(
                "SELECT forward_id, managed FROM node_inbound_relay WHERE id = ?1",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
        {
            Ok(info) => info,
            Err(e) => return err_code(-2, format!("数据库错误: {e}")),
        };
        if info.is_none() {
            return err_msg("中转不存在，未删除");
        }
        match tx.execute("DELETE FROM node_inbound_relay WHERE id = ?1", params![id]) {
            Ok(1) => {}
            Ok(_) => return err_msg("中转不存在，未删除"),
            Err(e) => return err_code(-2, format!("删除中转失败，未删除: {e}")),
        }
        let mut nids = Vec::new();
        if let Some((fid, managed)) = info {
            if managed != 0 && fid > 0 {
                {
                    let mut stmt = match tx
                        .prepare("SELECT DISTINCT node_id FROM forward_port WHERE forward_id = ?1")
                    {
                        Ok(stmt) => stmt,
                        Err(e) => {
                            return err_code(-2, format!("删除中转失败，未删除: {e}"))
                        }
                    };
                    let mapped = match stmt.query_map(params![fid], |r| r.get::<_, i64>(0)) {
                        Ok(mapped) => mapped,
                        Err(e) => {
                            return err_code(-2, format!("删除中转失败，未删除: {e}"))
                        }
                    };
                    match mapped.collect::<Result<Vec<_>, _>>() {
                        Ok(rows) => {
                            nids = rows.into_iter().filter(|&n| n > 0).collect()
                        }
                        Err(e) => {
                            return err_code(-2, format!("删除中转失败，未删除: {e}"))
                        }
                    }
                }
                for sql in [
                    "DELETE FROM forward_port WHERE forward_id = ?1",
                    "DELETE FROM nft_rule_binding WHERE forward_id = ?1",
                    "DELETE FROM forward_unblock_pending WHERE forward_id = ?1",
                    "DELETE FROM nft_counter_state WHERE forward_id = ?1",
                    "DELETE FROM forward WHERE id = ?1",
                ] {
                    if let Err(e) = tx.execute(sql, params![fid]) {
                        return err_code(-2, format!("删除中转转发失败，未删除: {e}"));
                    }
                }
            }
        }
        if let Err(e) = tx.commit() {
            return err_code(-2, format!("提交中转删除失败: {e}"));
        }
        nids
    };
    let mut sync_errors: Vec<String> = Vec::new();
    for sync_nid in sync_nids {
        if sync_nid <= 0 || is_external_node(&state, sync_nid) {
            continue;
        }
        if !state.ws.is_node_online(sync_nid).await {
            sync_errors.push(format!(
                "节点 {sync_nid} 离线，中继转发规则未下发删除（节点仍运行旧规则）"
            ));
        } else if let Err(e) = sync_node_nft_forwards(&state, sync_nid).await {
            sync_errors.push(format!("中继转发规则下发删除失败: {e}"));
        }
    }
    ok_with_sync_error(
        json!({ "id": id, "removed": true }),
        merge_sync_errors(None, sync_errors),
    )
}

pub async fn inbound_relay_probe(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let ids = i64_vec_field(&req, "ids");
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let rows: Vec<(i64, i64, i64, i64)> = conn
        .prepare(
            "SELECT r.id, COALESCE(f.tunnel_id, 0), r.forward_id, COALESCE(fp.node_id, 0)
             FROM node_inbound_relay r
             LEFT JOIN forward f ON f.id = r.forward_id
             LEFT JOIN forward_port fp ON fp.forward_id = r.forward_id AND fp.hop_index = 0
             ORDER BY r.id ASC",
        )
        .ok()
        .and_then(|mut stmt| {
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
                .ok()
                .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    // Collect probe plans first, then release the pooled
    // connection before the network probes.
    let plans: Vec<(i64, RelayProbePlan)> = rows
        .into_iter()
        .filter(|(rid, tunnel_id, forward_id, _)| {
            (ids.is_empty() || ids.contains(rid)) && *tunnel_id > 0 && *forward_id > 0
        })
        .map(|(rid, tunnel_id, forward_id, entry_node_id)| {
            (
                rid,
                relay_probe_plan(&state, &conn, tunnel_id, forward_id, entry_node_id),
            )
        })
        .collect();
    drop(conn);
    let mut out = serde_json::Map::new();
    for (rid, plan) in plans {
        out.insert(rid.to_string(), relay_latency_probe(&state, plan).await);
    }
    ok(Value::Object(out))
}

fn load_mux_inbounds(conn: &rusqlite::Connection, node_id: i64, mux_port: i64) -> Vec<Value> {
    conn.prepare(
        "SELECT id, name, protocol, port, mux_port, security
         FROM node_inbound
         WHERE node_id = ?1 AND enabled = 1 AND (mux_port > 0 OR port = ?2)
         ORDER BY inx ASC, id ASC",
    )
    .ok()
    .and_then(|mut s| {
        s.query_map(params![node_id, mux_port], |r| {
            let sec_s: String = r.get(5)?;
            let sec: Value = serde_json::from_str(&sec_s).unwrap_or_else(|_| json!({}));
            let sni = sec
                .get("sni")
                .or_else(|| sec.get("serverName"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "protocol": r.get::<_, String>(2)?,
                "port": r.get::<_, i64>(3)?,
                "muxPort": r.get::<_, i64>(4)?,
                "sni": sni,
            }))
        })
        .ok()
        .map(|it| it.flatten().collect())
    })
    .unwrap_or_default()
}

pub async fn port_mux_get(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId"], 0);
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let row: Option<PortMuxDetailRow> = conn
        .query_row(
            "SELECT enabled, listen, port, rules, fallback_target, fallback_proxy, status, last_error, config_hash, applied_hash, updated_time FROM node_port_mux WHERE node_id = ?1",
            params![node_id],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                ))
            },
        )
        .optional()
        .ok()
        .flatten();
    match row {
        Some((en, listen, port, rules, fb_t, fb_p, status, last_err, cfg_hash, app_hash, updated_time)) => {
            let inbounds = load_mux_inbounds(&conn, node_id, port);
            ok(json!({
                "nodeId": node_id,
                "enabled": en != 0,
                "listen": listen,
                "port": port,
                "rules": serde_json::from_str::<Value>(&rules).unwrap_or_else(|_| json!([])),
                "fallbackTarget": fb_t,
                "fallbackProxy": fb_p != 0,
                "status": status,
                "lastError": sanitize_kernel_last_error(&last_err),
                "synced": !cfg_hash.is_empty() && cfg_hash == app_hash,
                "updatedTime": updated_time,
                "inbounds": inbounds,
            }))
        }
        None => ok(json!({
            "nodeId": node_id,
            "enabled": false,
            "listen": "::",
            "port": 443,
            "rules": [],
            "fallbackTarget": "",
            "fallbackProxy": false,
            "status": "stopped",
            "lastError": "",
            "synced": false,
            "updatedTime": 0,
            "inbounds": load_mux_inbounds(&conn, node_id, 443),
        })),
    }
}

pub async fn port_mux_list(State(state): State<AppState>) -> ApiResult {
    let Ok(conn) = state.db.get() else {
        return err_code(-2, "数据库错误");
    };
    let Ok(mut stmt) = conn
        .prepare("SELECT node_id, enabled, listen, port, rules, fallback_target, fallback_proxy, status, last_error, config_hash, applied_hash, updated_time FROM node_port_mux")
    else {
        return err_code(-2, "数据库错误");
    };
    let rows: Vec<PortMuxListRow> = stmt
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get(9)?,
                r.get(10)?,
                r.get(11)?,
            ))
        })
        .ok()
        .map(|it| it.flatten().collect())
        .unwrap_or_default();
    let list: Vec<Value> = rows
        .into_iter()
        .map(|(nid, en, listen, port, rules, fb_t, fb_p, status, last_err, cfg_hash, app_hash, updated_time)| {
            let inbounds = load_mux_inbounds(&conn, nid, port);
            json!({
                "nodeId": nid,
                "enabled": en != 0,
                "listen": listen,
                "port": port,
                "rules": serde_json::from_str::<Value>(&rules).unwrap_or_else(|_| json!([])),
                "fallbackTarget": fb_t,
                "fallbackProxy": fb_p != 0,
                "status": status,
                "lastError": sanitize_kernel_last_error(&last_err),
                "synced": !cfg_hash.is_empty() && cfg_hash == app_hash,
                "updatedTime": updated_time,
                "inbounds": inbounds,
            })
        })
        .collect();
    ok(json!(list))
}

/// SNI mux route/fallback targets must be loopback: the mux fronts
/// local kernel inbounds and its fallback receives unauthenticated
/// traffic, so a non-loopback target would be an open TCP relay /
/// SSRF jump host. Mirrors the agent-side validation; `localhost`
/// is normalized to 127.0.0.1. Returns the normalized target.
fn validate_mux_loopback_target(raw: &str) -> Result<String, String> {
    let val = raw.trim();
    let (host, port_str) = if let Some(rest) = val.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| format!("非法目标地址: {raw}"))?;
        (h, p)
    } else {
        val.rsplit_once(':')
            .ok_or_else(|| format!("非法目标地址: {raw}"))?
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("非法目标端口: {raw}"))?;
    if port == 0 || host.trim().is_empty() {
        return Err(format!("非法目标地址: {raw}"));
    }
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(format!("127.0.0.1:{port}"));
    }
    let ip: std::net::IpAddr = host
        .trim()
        .parse()
        .map_err(|_| format!("SNI mux 目标必须是 loopback IP: {raw}"))?;
    let ip = match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => ip,
        },
        v4 => v4,
    };
    if !ip.is_loopback() {
        return Err(format!("SNI mux 目标必须是 loopback 地址: {raw}"));
    }
    Ok(match ip {
        std::net::IpAddr::V6(v6) => format!("[{v6}]:{port}"),
        std::net::IpAddr::V4(v4) => format!("{v4}:{port}"),
    })
}

pub async fn port_mux_save(State(state): State<AppState>, Json(req): Json<Value>) -> ApiResult {
    let node_id = i64_field(&req, &["nodeId"], 0);
    if node_id <= 0 {
        return err_msg("服务器ID不能为空");
    }
    if state
        .db
        .get()
        .ok()
        .and_then(|conn| {
            conn.query_row(
                "SELECT COALESCE(forward_mode, 'agent') = 'external' FROM node WHERE id = ?1",
                params![node_id],
                |r| r.get::<_, i64>(0),
            )
            .ok()
        })
        .unwrap_or(0)
        != 0
    {
        return err_msg("外部入口（无 Agent）不支持 443 端口复用");
    }
    let enabled = if bool_field(&req, &["enabled"], false) { 1 } else { 0 };
    let listen = {
        let l = str_field(&req, &["listen"]);
        if l.is_empty() { "::".into() } else { l }
    };
    let port = i64_field(&req, &["port"], 443);
    if !(1..=65535).contains(&port) {
        return err_msg("端口需在 1-65535 之间");
    }
    // Validate + normalize mux targets before persisting: routes and
    // fallback alike must be loopback (agent enforces the same).
    let mut rules_val = req.get("rules").cloned().unwrap_or_else(|| json!([]));
    if !rules_val.is_array() {
        return err_msg("SNI mux rules 必须是数组，未保存");
    }
    if let Some(arr) = rules_val.as_array_mut() {
        for rule in arr.iter() {
            if !rule.is_object() {
                return err_msg("SNI mux rules 每条必须是对象，未保存");
            }
        }
        for rule in arr.iter_mut() {
            match rule.get("target") {
                None | Some(Value::Null) => {}
                Some(Value::String(target)) => {
                    if !target.trim().is_empty() {
                        match validate_mux_loopback_target(target) {
                            Ok(normalized) => rule["target"] = json!(normalized),
                            Err(e) => return err_msg(e),
                        }
                    }
                }
                Some(_) => {
                    return err_msg("SNI mux rules 的 target 必须是字符串，未保存");
                }
            }
        }
    }
    let rules = rules_val.to_string();
    let fb_raw = str_field(&req, &["fallbackTarget"]);
    let fb_target = if fb_raw.trim().is_empty() {
        String::new()
    } else {
        match validate_mux_loopback_target(&fb_raw) {
            Ok(normalized) => normalized,
            Err(e) => return err_msg(format!("fallback {e}")),
        }
    };
    let fb_proxy = if bool_field(&req, &["fallbackProxy"], false) { 1 } else { 0 };
    let now = Utc::now().timestamp_millis();

    {
        let Ok(conn) = state.db.get() else {
            return err_code(-2, "数据库错误，端口复用未保存");
        };
        match conn.execute(
            "INSERT INTO node_port_mux (node_id, enabled, listen, port, rules, fallback_target, fallback_proxy, created_time, updated_time)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)
             ON CONFLICT(node_id) DO UPDATE SET enabled = excluded.enabled, listen = excluded.listen, port = excluded.port, rules = excluded.rules, fallback_target = excluded.fallback_target, fallback_proxy = excluded.fallback_proxy, updated_time = excluded.updated_time",
            params![node_id, enabled, listen, port, rules, fb_target, fb_proxy, now],
        ) {
            Ok(1) => {}
            Ok(_) => return err_code(-2, "保存端口复用失败：未写入任何行"),
            Err(e) => return err_code(-2, format!("保存端口复用失败，未保存: {e}")),
        }
    }

    let sync_error = if !state.ws.is_node_online(node_id).await {
        Some(format!(
            "节点 {node_id} 离线，端口复用配置已保存但未下发（节点仍运行旧配置）"
        ))
    } else {
        sync_node_port_mux(&state, node_id)
            .await
            .err()
            .map(|e| e.to_string())
    };
    let saved = port_mux_get(State(state), Json(json!({ "nodeId": node_id }))).await;
    match sync_error {
        None => saved,
        Some(e) => ok_with_sync_error(
            saved.0.data.unwrap_or_else(|| json!({ "nodeId": node_id })),
            Some(e),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn covered_pin_prerelease_flag_never_assumed_false() {
        let hash = "a".repeat(64);
        let assets: Vec<(&str, String)> = vec![
            ("amd64", "mita_{VER}_linux_amd64.tar.gz".into()),
            ("arm64", "mita_{VER}_linux_arm64.tar.gz".into()),
        ];
        let overrides = format!(
            r#"{{"mieru":{{"3.41.0":{{"amd64":"{hash}","arm64":"{hash}"}}}}}}"#
        );
        // Covered + persisted prerelease marker: flag is true,
        // the confirm gate sees it (the bypass being fixed).
        assert_eq!(
            covered_pin_flag(
                &overrides,
                r#"{"mieru":{"3.41.0":true}}"#,
                "mieru",
                "3.41.0",
                &assets
            ),
            Some(Some(true))
        );
        // Covered + persisted formal marker: offline, no prompt.
        assert_eq!(
            covered_pin_flag(
                &overrides,
                r#"{"mieru":{"3.41.0":false}}"#,
                "mieru",
                "v3.41.0",
                &assets
            ),
            Some(Some(false))
        );
        // Covered + no marker (manual pin / pre-marker install /
        // restored backup): unknown, never false.
        assert_eq!(
            covered_pin_flag(&overrides, "", "mieru", "3.41.0", &assets),
            Some(None)
        );
        assert_eq!(
            covered_pin_flag(&overrides, "not json", "mieru", "3.41.0", &assets),
            Some(None)
        );
        // Not covered (missing arch / other version / malformed
        // overrides): resolve via GitHub as before.
        let partial = format!(r#"{{"mieru":{{"3.41.0":{{"amd64":"{hash}"}}}}}}"#);
        assert_eq!(covered_pin_flag(&partial, "", "mieru", "3.41.0", &assets), None);
        assert_eq!(covered_pin_flag(&overrides, "", "mieru", "3.42.0", &assets), None);
        assert_eq!(covered_pin_flag("not json", "", "mieru", "3.41.0", &assets), None);
        assert_eq!(ResolveError::Hard("pin conflict".into()).into_message(), "pin conflict");
    }

    #[test]
    fn learned_prerelease_flag_requires_exact_tag_and_bool() {
        // Learned prerelease: gate sees Some(true), confirmRisk
        // required — the covered pin does not wave it through.
        assert_eq!(
            learned_prerelease_flag(
                &json!({"tag_name": "v26.12.22", "prerelease": true}),
                "26.12.22"
            ),
            Some(true)
        );
        assert_eq!(
            learned_prerelease_flag(
                &json!({"tag_name": "v26.5.9", "prerelease": false}),
                "v26.5.9"
            ),
            Some(false)
        );
        // Anything unusable stays unknown (covered-pin gate then
        // falls back to the admin pin instead of hard-refusing):
        // mismatched/renamed tag, missing or non-bool flag,
        // missing tag.
        assert_eq!(
            learned_prerelease_flag(
                &json!({"tag_name": "v26.12.23", "prerelease": true}),
                "26.12.22"
            ),
            None
        );
        assert_eq!(
            learned_prerelease_flag(&json!({"tag_name": "v26.5.9"}), "26.5.9"),
            None
        );
        assert_eq!(
            learned_prerelease_flag(
                &json!({"tag_name": "v26.5.9", "prerelease": "false"}),
                "26.5.9"
            ),
            None
        );
        assert_eq!(
            learned_prerelease_flag(&json!({"prerelease": false}), "26.5.9"),
            None
        );
    }

    #[test]
    fn admin_pin_overriding_official_digest_installs_despite_prerelease_flag() {
        // Regression (integration, build machine): xray 26.5.9 —
        // the panel minimum — is upstream-prerelease, and the
        // manual dummy pin (bbb…) conflicts with the official
        // digest. Learning the flag must not NEEDS_CONFIRM-refuse
        // the admin's explicit override pin.
        let assets: Vec<(&str, String)> = ["64", "arm64-v8a", "32", "arm32-v7a"]
            .iter()
            .map(|a| (*a, format!("Xray-linux-{a}.zip")))
            .collect();
        let dummy = "b".repeat(64);
        let official = "a".repeat(64);
        let overrides = format!(
            r#"{{"xray":{{"26.5.9":{{"64":"{dummy}","arm64-v8a":"{dummy}","32":"{dummy}","arm32-v7a":"{dummy}"}}}}}}"#
        );
        let release = json!({
            "tag_name": "v26.5.9",
            "prerelease": true,
            "assets": assets.iter().map(|(_, name)| json!({
                "name": name,
                "digest": format!("sha256:{official}"),
            })).collect::<Vec<_>>(),
        });
        assert!(covered_pin_overrides_official(
            &overrides, "xray", "26.5.9", &assets, &release
        ));
        // Gate as kernel_install evaluates an override pin: the
        // official flag is not applied, in-range version installs.
        assert_eq!(
            compat::evaluate_version_covered_pin("xray", "26.5.9", None),
            VersionGate::Allow
        );
        // A pin matching the official digests is not an override:
        // the learned prerelease flag still needs confirmation.
        let matching = overrides.replace(&dummy, &official);
        assert!(!covered_pin_overrides_official(
            &matching, "xray", "26.5.9", &assets, &release
        ));
        assert!(matches!(
            compat::evaluate_version_covered_pin("xray", "26.5.9", Some(true)),
            VersionGate::NeedsConfirm(_)
        ));
        // Mismatched tag / malformed official digest prove no
        // override (flag keeps gating, fail closed).
        let mut wrong_tag = release.clone();
        wrong_tag["tag_name"] = json!("v26.5.10");
        assert!(!covered_pin_overrides_official(
            &overrides, "xray", "26.5.9", &assets, &wrong_tag
        ));
        let malformed = json!({
            "tag_name": "v26.5.9",
            "prerelease": true,
            "assets": [{"name": "Xray-linux-64.zip", "digest": "sha256:not-hex"}],
        });
        assert!(!covered_pin_overrides_official(
            &overrides, "xray", "26.5.9", &assets, &malformed
        ));
        assert_eq!(official_asset_digest(&malformed, "Xray-linux-64.zip"), None);
    }

    #[test]
    fn merge_official_hashes_keeps_admin_pin_and_fills_missing_archs() {
        // Partial admin pin conflicting with the official digest:
        // the pin wins for its arch, official fills the rest —
        // installable, never a hard refusal or silent overwrite.
        let dummy = "b".repeat(64);
        let official = "a".repeat(64);
        let root = json!({"xray": {"26.5.9": {"64": dummy}}});
        let mut official_map = serde_json::Map::new();
        official_map.insert("64".into(), json!(official));
        official_map.insert("arm64-v8a".into(), json!(official));
        let merged =
            merge_official_hashes_with_admin_pin(&root, "xray", "26.5.9", &official_map)
                .unwrap();
        assert_eq!(merged["64"], json!("b".repeat(64)));
        assert_eq!(merged["arm64-v8a"], json!("a".repeat(64)));
        // Malformed existing pin is the hard integrity error.
        let bad = json!({"xray": {"26.5.9": {"64": "not-a-hash"}}});
        assert!(merge_official_hashes_with_admin_pin(&bad, "xray", "26.5.9", &official_map)
            .is_err());
        // No existing pin: official digests pass through.
        let merged = merge_official_hashes_with_admin_pin(
            &json!({}),
            "xray",
            "26.5.9",
            &official_map,
        )
        .unwrap();
        assert_eq!(merged["64"], json!("a".repeat(64)));
    }

    #[test]
    fn rotate_credentials_covers_aliases_and_refuses_per_subscription() {
        // Hysteria2: auth password, psk alias and obfs password
        // (both spellings) all rotate together.
        let mut settings = json!({
            "password": "old-pw", "psk": "old-pw",
            "obfsPassword": "old-obfs", "obfs-password": "old-obfs",
        });
        let mut security = json!({ "type": "tls" });
        assert!(rotate_inbound_credentials("hysteria2", &mut settings, &mut security));
        for key in ["password", "psk"] {
            assert_ne!(settings[key], "old-pw", "{key}");
        }
        assert_eq!(settings["password"], settings["psk"]);
        for key in ["obfsPassword", "obfs-password"] {
            assert_ne!(settings[key], "old-obfs", "{key}");
        }
        assert_eq!(settings["obfsPassword"], settings["obfs-password"]);

        // Reality + shadowtls alias spellings follow.
        let mut settings = json!({ "uuid": "old-uuid" });
        let mut security = json!({
            "type": "reality", "realityPrivateKey": "old-sk",
            "privateKey": "old-sk", "realityPublicKey": "old-pk",
            "publicKey": "old-pk", "realityShortIds": ["old-sid"],
            "shortIds": ["old-sid"], "shortId": "old-sid",
        });
        assert!(rotate_inbound_credentials("vless", &mut settings, &mut security));
        assert_ne!(settings["uuid"], "old-uuid");
        assert_eq!(security["realityPrivateKey"], security["privateKey"]);
        assert_ne!(security["realityPrivateKey"], "old-sk");
        assert_eq!(security["realityPublicKey"], security["publicKey"]);
        assert_ne!(security["realityPublicKey"], "old-pk");
        assert_eq!(security["realityShortIds"], security["shortIds"]);
        assert_eq!(security["realityShortIds"][0], security["shortId"]);
        assert_ne!(security["shortId"], "old-sid");

        let mut settings = json!({ "password": "old-pw" });
        let mut security = json!({
            "type": "shadowtls", "shadowTlsPassword": "old-st",
            "password": "old-st",
        });
        assert!(rotate_inbound_credentials("trojan", &mut settings, &mut security));
        assert_eq!(security["shadowTlsPassword"], security["password"]);
        assert_ne!(security["shadowTlsPassword"], "old-st");

        // Naive/mieru: no inbound credential, even with a stray
        // imported password key — refuse, mutate nothing.
        for proto in ["naive", "mieru"] {
            let mut settings = json!({ "password": "imported-pw" });
            let mut security = json!({ "type": "tls" });
            assert!(!rotate_inbound_credentials(proto, &mut settings, &mut security));
            assert_eq!(settings["password"], "imported-pw");
        }
    }

    #[test]
    fn import_warning_total_expands_collapses() {
        assert_eq!(import_warning_total(&[]), 0);
        assert_eq!(
            import_warning_total(&[
                "[skipped] a".into(),
                "[skipped] b ×10".into(),
                "[skipped] c ×1".into(),
            ]),
            12
        );
    }

    #[test]
    fn probe_ids_deduped_and_capped_with_over_cap_reported() {
        let ids: Vec<i64> = (0..250).chain([0, 1, 2]).collect();
        let (to_probe, over_cap) = cap_probe_ids(&ids);
        assert_eq!(to_probe.len(), MAX_PROBE_IDS);
        assert_eq!(over_cap.len(), 50);
        assert_eq!(over_cap[0], 200);
        let (to_probe, over_cap) = cap_probe_ids(&[5, 5, 6]);
        assert_eq!(to_probe, vec![5, 6]);
        assert!(over_cap.is_empty());
    }

    #[test]
    fn external_link_replacement_parses_exactly_one_node() {
        let uuid = "11111111-2222-3333-4444-555555555555";
        let link = format!("vless://{uuid}@example.com:8443?security=tls#new-name");
        let (node, _degraded) = parse_external_link_replacement(&link).unwrap();
        assert_eq!(node.protocol, "vless");
        assert_eq!(node.server, "example.com");
        assert_eq!(node.port, 8443);
        // Two nodes: refuse, never pick one silently.
        let two = format!("{link}\n{link}");
        let err = parse_external_link_replacement(&two).unwrap_err();
        assert!(err.contains("只能粘贴一个"), "{err}");
        assert!(!err.contains(uuid), "{err}");
        // Garbage: refuse without echoing the input.
        let err = parse_external_link_replacement("not a link secret-token").unwrap_err();
        assert!(err.contains("未识别"), "{err}");
        assert!(!err.contains("secret-token"), "{err}");
    }

    #[test]
    fn p2_warning_and_sync_error_responses_are_not_plain_success() {
        let plain = ok_with_warning(json!({ "updated": 2 }), None);
        assert_eq!(plain.0.code, 0);
        assert_eq!(plain.0.msg, "操作成功");
        let warned = ok_with_warning(
            json!({ "updated": 1, "failed": 1 }),
            Some("标签已保存 1 个，1 个入站不存在".into()),
        );
        assert_eq!(warned.0.code, 0);
        assert!(warned.0.msg.contains("不存在"), "{}", warned.0.msg);
        assert_eq!(warned.0.data.unwrap()["failed"], 1);
        let sync = ok_with_sync_error(
            json!({ "id": 7 }),
            Some("节点 1 离线，配置未下发".into()),
        );
        assert!(sync.0.msg.contains("下发到节点失败"), "{}", sync.0.msg);
        assert_eq!(
            sync.0.data.unwrap()["syncError"],
            "节点 1 离线，配置未下发"
        );
    }

    fn acme_security() -> Value {
        json!({
            "type": "tls",
            "sni": "node.example.com",
            "certMode": "acme",
            "acmeDns": "cloudflare",
            "acmeDnsKey": "cf-token",
        })
    }

    #[test]
    fn acme_mask_hides_credentials_and_marks_set() {
        let mut sec = acme_security();
        mask_acme_credentials(&mut sec);
        assert!(sec.get("acmeDnsKey").is_none());
        assert!(sec.get("acmeDnsSecret").is_none());
        assert_eq!(sec["acmeDnsSet"], json!(true));

        // AliDNS needs both halves to count as set.
        let mut sec = json!({
            "type": "tls", "certMode": "acme", "acmeDns": "alidns",
            "acmeDnsKey": "ak-id",
        });
        mask_acme_credentials(&mut sec);
        assert_eq!(sec["acmeDnsSet"], json!(false));
    }

    #[test]
    fn acme_edit_empty_credentials_keep_stored() {
        let cur = acme_security();
        // Form edit: masked fields come back empty/missing.
        let mut sec = json!({
            "type": "tls", "sni": "node.example.com", "certMode": "acme",
            "acmeDns": "cloudflare",
        });
        preserve_and_validate_acme(&mut sec, Some(&cur), "singbox").unwrap();
        assert_eq!(sec["acmeDnsKey"], json!("cf-token"));

        // Provider field omitted entirely: keep provider + creds.
        let mut sec = json!({
            "type": "tls", "sni": "node.example.com", "certMode": "acme",
        });
        preserve_and_validate_acme(&mut sec, Some(&cur), "singbox").unwrap();
        assert_eq!(sec["acmeDns"], json!("cloudflare"));
        assert_eq!(sec["acmeDnsKey"], json!("cf-token"));
    }

    #[test]
    fn acme_explicit_http_clears_credentials() {
        let cur = acme_security();
        let mut sec = json!({
            "type": "tls", "sni": "node.example.com", "certMode": "acme",
            "acmeDns": "",
        });
        preserve_and_validate_acme(&mut sec, Some(&cur), "singbox").unwrap();
        assert!(sec.get("acmeDns").is_none());
        assert!(sec.get("acmeDnsKey").is_none());
    }

    #[test]
    fn acme_provider_switch_does_not_carry_credentials() {
        let cur = acme_security();
        let mut sec = json!({
            "type": "tls", "sni": "node.example.com", "certMode": "acme",
            "acmeDns": "alidns",
        });
        // Old Cloudflare token must not fill AliDNS fields; the
        // save is rejected instead of silently downgrading.
        assert!(preserve_and_validate_acme(&mut sec, Some(&cur), "singbox").is_err());
    }

    #[test]
    fn acme_silent_downgrade_shapes_rejected() {
        // No TLS at all.
        let mut sec = json!({ "type": "none", "certMode": "acme", "sni": "a.example.com" });
        assert!(preserve_and_validate_acme(&mut sec, None, "singbox").is_err());
        // Wrong kernel.
        let mut sec = acme_security();
        assert!(preserve_and_validate_acme(&mut sec, None, "xray").is_err());
        // IP SNI.
        let mut sec = json!({
            "type": "tls", "certMode": "acme", "sni": "203.0.113.7",
        });
        assert!(preserve_and_validate_acme(&mut sec, None, "singbox").is_err());
        // Named provider without credentials (would render HTTP-01).
        let mut sec = json!({
            "type": "tls", "certMode": "acme", "sni": "a.example.com",
            "acmeDns": "cloudflare",
        });
        assert!(preserve_and_validate_acme(&mut sec, None, "singbox").is_err());
        // Unknown provider.
        let mut sec = json!({
            "type": "tls", "certMode": "acme", "sni": "a.example.com",
            "acmeDns": "route53", "acmeDnsKey": "k",
        });
        assert!(preserve_and_validate_acme(&mut sec, None, "singbox").is_err());
        // Unknown certMode.
        let mut sec = json!({ "type": "tls", "certMode": "magic" });
        assert!(preserve_and_validate_acme(&mut sec, None, "singbox").is_err());
        // Leaving ACME strips stored credentials.
        let mut sec = json!({
            "type": "tls", "certMode": "self", "acmeDnsKey": "cf-token",
        });
        preserve_and_validate_acme(&mut sec, None, "singbox").unwrap();
        assert!(sec.get("acmeDnsKey").is_none());
    }

    #[test]
    fn acme_dns_warning_family_matrix() {
        let ip = |t: &str| t.parse::<std::net::IpAddr>().unwrap();
        let declared = vec![
            "203.0.113.7".to_string(),
            "".to_string(),
            "2001:db8::7".to_string(),
            "".to_string(),
        ];
        // Both families line up: silent.
        assert!(acme_dns_warning(
            "node.example.com",
            &[ip("203.0.113.7"), ip("2001:db8::7")],
            &declared,
            None,
        )
        .is_none());
        // A right, AAAA wrong: LE prefers IPv6, must warn.
        let w = acme_dns_warning(
            "node.example.com",
            &[ip("203.0.113.7"), ip("2001:db8::99")],
            &declared,
            None,
        )
        .unwrap();
        assert!(w.contains("AAAA") && w.contains("2001:db8::99"), "{w}");
        assert!(w.contains("203.0.113.7"), "{w}");
        // AAAA right, A wrong: warn on A.
        let w = acme_dns_warning(
            "node.example.com",
            &[ip("198.51.100.9"), ip("2001:db8::7")],
            &declared,
            None,
        )
        .unwrap();
        assert!(w.contains("A 记录") && w.contains("198.51.100.9"), "{w}");
        // Fully disjoint (the wrong-IP incident shape).
        let w = acme_dns_warning(
            "node.example.com",
            &[ip("198.51.100.9")],
            &declared,
            None,
        )
        .unwrap();
        assert!(w.contains("node.example.com") && w.contains("特殊拓扑"), "{w}");
        // No records / resolution failure: warn, never silent.
        assert!(acme_dns_warning("node.example.com", &[], &declared, None)
            .unwrap()
            .contains("没有 A/AAAA"));
        assert!(acme_dns_warning(
            "node.example.com",
            &[],
            &declared,
            Some("DNS 查询超时（3 秒）"),
        )
        .unwrap()
        .contains("解析失败"));
        // Node has only IPv4 but the domain publishes AAAA:
        // HTTP-01 validation may land on the v6 answer.
        let v4_only = vec!["203.0.113.7".to_string()];
        assert!(acme_dns_warning(
            "node.example.com",
            &[ip("203.0.113.7"), ip("2001:db8::7")],
            &v4_only,
            None,
        )
        .unwrap()
        .contains("AAAA"));
        // extra_ips hit (comma list + CIDR) counts as the node.
        let with_extra = vec![
            "203.0.113.7".to_string(),
            "".to_string(),
            "".to_string(),
            "198.51.100.9, 2001:db8:1::/48".to_string(),
        ];
        assert!(acme_dns_warning(
            "node.example.com",
            &[ip("198.51.100.9"), ip("2001:db8:1::5")],
            &with_extra,
            None,
        )
        .is_none());
        // No declared node IP at all: say so instead of guessing.
        let w = acme_dns_warning(
            "node.example.com",
            &[ip("203.0.113.7")],
            &["node.example.org".to_string()],
            None,
        )
        .unwrap();
        assert!(w.contains("未登记"), "{w}");
    }

    #[test]
    fn acme_dns_check_domain_scope() {
        // Wildcard / non-ACME / IP SNI skip the precheck.
        assert!(acme_dns_check_domain(&json!({
            "certMode": "acme", "sni": "*.example.com",
        }))
        .is_none());
        assert!(acme_dns_check_domain(&json!({
            "certMode": "self", "sni": "node.example.com",
        }))
        .is_none());
        assert!(acme_dns_check_domain(&json!({
            "certMode": "acme", "sni": "203.0.113.7",
        }))
        .is_none());
        // Trailing dot + case normalize; serverName fallback.
        assert_eq!(
            acme_dns_check_domain(&json!({
                "certMode": "ACME", "serverName": "Node.Example.COM.",
            })),
            Some("node.example.com".to_string())
        );
        // Render aliases resolve to the same checked domain.
        assert_eq!(
            acme_dns_check_domain(&json!({
                "cert-mode": "acme", "serverNames": ["a.example.com"],
            })),
            Some("a.example.com".to_string())
        );
    }

    #[test]
    fn save_port_overlap_sees_extra_hop_range_both_ways() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node_inbound (
                id INTEGER PRIMARY KEY, node_id INTEGER, source_id INTEGER,
                external INTEGER, name TEXT, protocol TEXT, port INTEGER,
                mux_port INTEGER, transport TEXT, settings TEXT,
                extra TEXT, enabled INTEGER);
             INSERT INTO node_inbound VALUES
                (2, 1, 0, 0, 'udp-in', 'tuic', 20015, 0, '{}', '{}', '{}', 1),
                (3, 1, 0, 0, 'hop-in', 'hysteria2', 21000, 0, '{}', '{}',
                 '{\"hopFrom\":21010,\"hopTo\":21020}', 1);",
        )
        .unwrap();
        let check = |port: i64, extra: Value| {
            validate_port_overlap(
                &conn,
                1,
                0,
                "cand",
                "hysteria2",
                port,
                0,
                &json!({}),
                &json!({}),
                &extra,
                true,
            )
        };
        // Candidate's extra hop range covering a stock UDP port.
        let e = check(20000, json!({ "hopFrom": 20010, "hopTo": 20020 }))
            .unwrap_err();
        assert!(e.contains("端口跳跃范围 20010-20020"), "{e}");
        assert!(e.contains("udp-in"), "{e}");
        // Stock row's extra hop range covering the candidate.
        let e = check(21015, json!({})).unwrap_err();
        assert!(e.contains("hop-in"), "{e}");
        assert!(e.contains("端口跳跃范围 21010-21020"), "{e}");
        // No overlap either way passes; a malformed candidate
        // range is refused at save, not stored to fail at sync.
        check(22000, json!({ "hopFrom": 22010, "hopTo": 22020 })).unwrap();
        assert!(check(22000, json!({ "hopFrom": 22010 })).is_err());
    }

    #[test]
    fn precheck_summary_counting_and_coverage() {
        let issues = vec![
            json!({"nodeId":1,"kernelId":10,"kernelType":"xray","inboundId":5,"category":"sync-block","reason":"a"}),
            json!({"nodeId":1,"kernelId":10,"kernelType":"xray","inboundId":5,"category":"notice","reason":"b"}),
            json!({"nodeId":1,"kernelId":10,"kernelType":"xray","inboundId":6,"category":"start-failure","reason":"c"}),
            // Kernel-level: download spec on kernel 10.
            json!({"nodeId":1,"kernelId":10,"kernelType":"xray","inboundId":0,"category":"sync-block","reason":"d"}),
            // Port-mux on two nodes shares kernelId 0 but is two
            // affected kernels, not one.
            json!({"nodeId":1,"kernelId":0,"kernelType":"port-mux","inboundId":0,"category":"sync-block","reason":"e"}),
            json!({"nodeId":2,"kernelId":0,"kernelType":"port-mux","inboundId":0,"category":"sync-block","reason":"f"}),
        ];
        let sum = precheck_summary(7, &issues);
        assert_eq!(sum["checked"], 7);
        assert_eq!(sum["issueCount"], 6);
        assert_eq!(sum["affectedInboundCount"], 2);
        assert_eq!(sum["kernelLevelIssueCount"], 3);
        assert_eq!(sum["affectedKernelCount"], 3);
        assert_eq!(sum["byCategory"]["syncBlock"], 4);
        assert_eq!(sum["byCategory"]["startFailure"], 1);
        assert_eq!(sum["byCategory"]["notice"], 1);
        assert_eq!(sum["byCategory"]["other"], 0);
        let not_covered = sum["coverage"]["notCovered"].as_array().unwrap();
        assert!(not_covered.len() >= 5);
        assert!(sum["coverage"]["scope"].as_str().unwrap().contains("禁用"));
        // Clean precheck: zero counts, coverage still stated.
        let clean = precheck_summary(3, &[]);
        assert_eq!(clean["issueCount"], 0);
        assert_eq!(clean["affectedInboundCount"], 0);
    }

    #[test]
    fn precheck_issues_truncated_counts_stay_full() {
        let issues: Vec<Value> = (0..PRECHECK_ISSUES_CAP + 5)
            .map(|i| json!({"inboundId": i + 1, "category": "sync-block", "reason": "x".repeat(600)}))
            .collect();
        let sum = precheck_summary(0, &issues);
        assert_eq!(sum["issueCount"], PRECHECK_ISSUES_CAP + 5);
        let (listed, truncated) = truncate_precheck_issues(issues);
        assert!(truncated);
        assert_eq!(listed.len(), PRECHECK_ISSUES_CAP);
        let reason = listed[0]["reason"].as_str().unwrap();
        assert!(reason.chars().count() <= PRECHECK_REASON_CAP + 8, "{reason}");
        assert!(reason.ends_with("（已截断）"));
        let (listed, truncated) = truncate_precheck_issues(vec![json!({"reason": "short"})]);
        assert!(!truncated);
        assert_eq!(listed[0]["reason"], "short");
    }

    #[test]
    fn kernel_control_params_and_admin_guard() {
        for ok in ["start", "stop", "restart", "remove", "uninstall"] {
            assert!(kernel_control_action_valid(ok), "{ok}");
            assert!(kernel_action_triggers_firewall_sync(ok), "{ok}");
        }
        for bad in ["", "kill", "logs", "start;rm", "START"] {
            assert!(!kernel_control_action_valid(bad), "{bad}");
            assert!(!kernel_action_triggers_firewall_sync(bad), "{bad}");
        }
        let admin = Some(Extension(AuthUser {
            user_id: 1,
            username: "admin".into(),
            role_id: 0,
        }));
        assert!(kernel_admin_denied(&admin).is_none());
        let user = Some(Extension(AuthUser {
            user_id: 2,
            username: "u".into(),
            role_id: 1,
        }));
        assert!(kernel_admin_denied(&user).is_some());
        assert!(kernel_admin_denied(&None).is_some());
        assert!(KNOWN_KERNEL_TYPES.contains(&"singbox"));
        assert!(!KNOWN_KERNEL_TYPES.contains(&"bogus"));
    }

    #[test]
    fn kernel_version_charset() {
        assert!(valid_kernel_version("25.1.1"));
        assert!(valid_kernel_version("v1.11.0-beta.1"));
        assert!(!valid_kernel_version("../latest"));
        assert!(!valid_kernel_version("1.0/../../x"));
        assert!(!valid_kernel_version(""));
        assert!(!valid_kernel_version("-rf"));
    }
    #[test]
    fn relay_parse_host_port() {
        assert_eq!(parse_host_port("example.com:8443"), ("example.com".into(), 8443));
        assert_eq!(parse_host_port("[2001:db8::1]:443"), ("2001:db8::1".into(), 443));
        assert_eq!(parse_host_port("example.com"), ("example.com".into(), 443));
        assert_eq!(parse_host_port("2001:db8::1"), ("2001:db8::1".into(), 443));
    }

    #[test]
    fn kernel_list_sql_counts_inbounds_in_one_query() {
        let conn = rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE node (id INTEGER PRIMARY KEY, name TEXT, status INTEGER);
             CREATE TABLE node_kernel (id INTEGER PRIMARY KEY, node_id INTEGER,
                kernel_type TEXT, version TEXT, installed_version TEXT, status TEXT,
                last_error TEXT, config_hash TEXT, applied_hash TEXT,
                enabled INTEGER, updated_time INTEGER,
                binary_version TEXT DEFAULT '', deprecation_warnings TEXT DEFAULT '',
                version_risk_confirmed_for TEXT DEFAULT '');
             CREATE TABLE node_inbound (id INTEGER PRIMARY KEY, kernel_id INTEGER);
             INSERT INTO node VALUES (1, 'n1', 1), (2, 'n2', 0);
             INSERT INTO node_kernel VALUES
                (10, 1, 'xray', '1', '1', 'running', '', 'h', 'h', 1, 100, '', '', ''),
                (11, 1, 'sing-box', '1', '1', 'running', '', 'h', 'h', 1, 100, '', '', ''),
                (12, 2, 'xray', '1', '1', 'running', '', 'h', 'h', 1, 100, '', '', '');
             INSERT INTO node_inbound (kernel_id) VALUES (10), (10), (12);",
        )
        .unwrap();
        let counts = |sql: &str, node_id: Option<i64>| -> Vec<(i64, i64)> {
            let mut stmt = conn.prepare(sql).unwrap();
            let mapper = |r: &rusqlite::Row<'_>| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(13)?))
            };
            match node_id {
                Some(id) => stmt
                    .query_map(rusqlite::params![id], mapper)
                    .unwrap()
                    .flatten()
                    .collect(),
                None => stmt.query_map([], mapper).unwrap().flatten().collect(),
            }
        };
        // Kernel with no inbounds reports 0, not a missing row.
        assert_eq!(
            counts(KERNEL_LIST_SQL_ALL, None),
            vec![(10, 2), (11, 0), (12, 1)]
        );
        assert_eq!(
            counts(KERNEL_LIST_SQL_BY_NODE, Some(1)),
            vec![(10, 2), (11, 0)]
        );
    }

    #[test]
    fn modeled_mirror_cleared_keys_do_not_resurrect() {
        // Table-driven: every modeled key and stored alias, when
        // absent from the update payload (cleared in the form),
        // must not resurrect from the stored object; derived keys
        // likewise. Only the unmodeled knob survives. The alias
        // lists are spelled out here so dropping one from the
        // MODELED_* constants fails this test.
        let settings_aliases = [
            "uuid", "flow", "password", "psk", "method",
            "ssSubscriptionUsers", "snellVersion", "version",
            "snellMode", "masquerade", "obfsPassword", "obfs-password",
            "obfs_password", "obfsType", "obfs_type", "obfs-type",
            "obfsMinPacketSize", "obfsMaxPacketSize",
            "obfs_min_packet_size", "obfs_max_packet_size",
            "geckoMinPacketSize", "geckoMaxPacketSize",
            "gecko_min_packet_size", "gecko_max_packet_size",
            "minPacketSize", "maxPacketSize", "portHopping",
            "port-hopping", "port_hopping", "ports", "mport",
            "username", "alterId", "aid", "alter_id", "alter-id",
            "cipher", "security", "decryption", "packetEncoding",
            "packet-encoding", "packet_encoding",
            "supportX25519Mlkem768", "support-x25519mlkem768", "udp",
            "udpOverTcp", "udp-over-tcp", "udp_over_tcp",
            "udpOverTcpVersion", "multiplex", "multiplexOpts",
            "multiplex-opts", "multiplex_opts", "smux", "tcpFastOpen",
            "tcp-fast-open", "tfo", "privateKey", "peerPrivateKey",
            "peerAddress", "mtu", "mieruMultiplexing",
            "mieruHandshakeMode", "paddingScheme", "padding_scheme",
            "idleSessionCheckInterval", "idle_session_check_interval",
            "idle-session-check-interval", "idleSessionTimeout",
            "idle_session_timeout", "idle-session-timeout",
            "minIdleSession", "min_idle_session", "min-idle-session",
            "quic", "congestionControl", "congestion_control",
            "congestion", "extraHeaders", "extra_headers",
            "insecureConcurrency", "insecure_concurrency", "reuse",
            "userkey", "userKey", "globalPadding", "global_padding",
            "global-padding", "authenticatedLength",
            "authenticated_length", "authenticated-length", "up",
            "down", "upMbps", "up_mbps", "up-mbps", "downMbps",
            "down_mbps", "down-mbps", "ignoreClientBandwidth",
            "ignore_client_bandwidth", "bbrProfile", "bbr_profile",
            "hopInterval", "hop_interval", "hop-interval",
            "authTimeout", "auth_timeout", "auth-timeout", "zeroRtt",
            "zero_rtt", "zero-rtt", "zeroRttHandshake",
            "zero_rtt_handshake", "reduceRtt", "reduce-rtt",
            "heartbeat", "udpOverStream", "udp_over_stream",
            "udp-over-stream", "portRange", "port-range",
            "trafficPattern", "traffic-pattern", "dnsStrategy",
            "dns_strategy", "dns-strategy", "dualStack", "dual_stack",
            "dual-stack", "listen",
            "listenIPAddress", "preSharedKey", "presharedKey",
            "pre_shared_key", "peerPreSharedKey", "address",
            "localAddress", "addresses", "obfsHost", "obfs-host",
            "udpRelayMode", "udp_relay_mode", "disableSni",
            "disable-sni", "disable_sni", "reserved", "keepalive",
            "persistentKeepalive", "persistent-keepalive",
            "persistentKeepaliveInterval", "dns", "dnsServers",
            "allowedIps", "allowed_ips", "allowedIPs", "obfs",
            "obfsMode", "obfs-mode",
            // Frontend alias spellings: must be stripped, not
            // resurrected from the stored object.
            "allowed-ips", "allowedips", "bbr-profile", "congestion-control",
            "congestion-controller", "congestion_controller",
            "quicCongestionControl", "quic_congestion_control",
            "quic-congestion-control",
            "dns-server", "dns-servers", "dnsServer", "dns_servers",
            "extra-headers", "gecko-max-packet-size",
            "gecko-min-packet-size", "handshake-mode", "handshakeMode",
            "ignore-client-bandwidth", "insecure-concurrency",
            "max-packet-size", "max_packet_size", "mieru-handshake-mode",
            "mieru-multiplexing", "mieru_handshake_mode",
            "mieru_multiplexing", "min-packet-size", "min_packet_size",
            "mode", "multiplexing", "obfs-max-packet-size",
            "obfs-min-packet-size", "peer-address", "peer-private-key",
            "peer_address", "persistent-keepalive-interval",
            "persistent_keepalive_interval", "pre-shared-key",
            "preshared-key", "presharedkey", "private-key", "snell-mode",
            "snell_mode", "ss-subscription-users", "ss_subscription_users",
            "supportX25519MLKEM768", "support_x25519_mlkem768",
            "tcp_fast_open", "traffic_pattern", "udp-over-tcp-version",
            "udp-relay-mode", "udp_over_tcp_version", "user", "user-key",
            "user_key",
            // Derived: never preserved.
            "publicKey", "peerPublicKey", "encryption",
        ];
        let mut cur = serde_json::Map::new();
        for key in settings_aliases {
            cur.insert(key.to_string(), json!("stored"));
        }
        cur.insert("unmodeledKnob".into(), json!(7));
        let out = merge_preserved_object(
            &Value::Object(cur),
            json!({ "uuid": "u" }),
            MODELED_SETTINGS_KEYS,
            DERIVED_SETTINGS_KEYS,
        );
        assert_eq!(out, json!({ "uuid": "u", "unmodeledKnob": 7 }));

        let security_aliases = [
            "type", "sni", "serverName", "serverNames", "alpn",
            "fingerprint", "certFingerprint", "pinSHA256", "certMode",
            "certFile", "certPath", "keyFile", "keyPath",
            "realityDest", "dest", "realityPrivateKey", "privateKey",
            "realityShortIds", "shortIds", "realityShortId", "shortId",
            "realityMinClientVer", "minClientVer", "realityXver",
            "shadowTlsPassword", "shadowTlsVersion",
            "shadowTlsHandshakeHost", "shadowTlsHandshakePort",
            "shadowTlsFingerprint", "acmeEmail", "acmeDns",
            "acmeDnsKey", "acmeDnsSecret",
            // Frontend alias spellings: must be stripped, not
            // resurrected from the stored object.
            "cert-fingerprint", "cert-mode", "certificateFingerprint",
            "client-fingerprint", "clientFingerprint", "fp", "password",
            "pcs", "servername", "shadow-tls-fingerprint",
            "shadow_tls_fingerprint", "shadow_tls_version",
            "shadow_tls_password", "shadow-tls-password",
            "shadow_tls_handshake_host", "shadow_tls_handshake_port",
            "shadow-tls-handshake-host", "shadow-tls-handshake-port",
            "shadow-tls-version", "tlsHost", "version", "xver",
            // Derived: never preserved.
            "realityPublicKey", "publicKey", "acmeDnsSet",
        ];
        let mut cur = serde_json::Map::new();
        for key in security_aliases {
            cur.insert(key.to_string(), json!("stored"));
        }
        cur.insert("unmodeledKnob".into(), json!(1));
        let out = merge_preserved_object(
            &Value::Object(cur),
            json!({ "type": "tls" }),
            MODELED_SECURITY_KEYS,
            DERIVED_SECURITY_KEYS,
        );
        assert_eq!(out, json!({ "type": "tls", "unmodeledKnob": 1 }));

        let transport_aliases = [
            "type", "path", "host", "headers", "maxEarlyData",
            "max_early_data", "max-early-data", "serviceName",
            "authority", "grpcAuthority", "multiMode", "multi_mode",
            "multi-mode", "mode",
            // Frontend alias spellings: must be stripped, not
            // resurrected from the stored object.
            "grpc-service-name", "service-name", "service_name", "ws-path",
            "wsHost",
        ];
        let mut cur = serde_json::Map::new();
        for key in transport_aliases {
            cur.insert(key.to_string(), json!("stored"));
        }
        cur.insert("unmodeledKnob".into(), json!(2));
        let out = merge_preserved_object(
            &Value::Object(cur),
            json!({ "type": "ws" }),
            MODELED_TRANSPORT_KEYS,
            &[],
        );
        assert_eq!(out, json!({ "type": "ws", "unmodeledKnob": 2 }));
    }

    #[test]
    fn update_protocol_mismatch_rejected_and_tags_distinguish_absent() {
        // Protocol: absent/empty/same (any case) keep, different
        // is an explicit error so nothing is saved under a lie.
        assert!(validate_update_protocol(&json!({}), "vless").is_ok());
        assert!(validate_update_protocol(&json!({"protocol": ""}), "vless").is_ok());
        assert!(validate_update_protocol(&json!({"protocol": "VLESS"}), "vless").is_ok());
        let e = validate_update_protocol(&json!({"protocol": "trojan"}), "vless")
            .unwrap_err();
        assert!(e.contains("协议不可修改"), "{e}");
        assert!(validate_update_protocol(&json!({"protocol": 42}), "vless").is_err());

        // Tags: absent keeps stored, explicit empty array clears,
        // explicit list replaces.
        let stored = "[\"a\",\"b\"]";
        assert_eq!(resolve_update_tags(&json!({}), stored), stored);
        assert_eq!(resolve_update_tags(&json!({"tags": []}), stored), "[]");
        assert_eq!(
            resolve_update_tags(&json!({"tags": [" c ", ""]}), stored),
            "[\"c\"]"
        );
    }

    #[test]
    fn merged_security_preserves_only_on_same_type() {
        let cur = json!({
            "type": "reality", "sni": "a.example.com",
            "realityDest": "a.example.com:443", "unmodeledKnob": 3,
        });
        // Same type: unmodeled survives, modeled cleared stays clear.
        let out = merged_security(
            &json!({ "security": { "type": "reality", "sni": "b.example.com" } }),
            &cur,
        );
        assert_eq!(out["unmodeledKnob"], 3);
        assert!(out.get("realityDest").is_none(), "{out}");
        // Type change: old type's unmodeled residue is dropped.
        let out = merged_security(
            &json!({ "security": { "type": "tls", "sni": "b.example.com" } }),
            &cur,
        );
        assert!(out.get("unmodeledKnob").is_none(), "{out}");
        assert_eq!(out["type"], "tls");
        // Absent security keeps the stored object whole.
        assert_eq!(merged_security(&json!({}), &cur), cur);
    }

    #[test]
    fn merged_security_pin_aliases_normalize_and_clear() {
        // The modeled table covers every pin/SNI/ShadowTLS
        // spelling share.rs reads, so no alias can drift out
        // of the edit merge again.
        for keys in [
            CERT_FINGERPRINT_KEYS,
            CERT_PUBLIC_KEY_FINGERPRINT_KEYS,
            SNI_SCALAR_KEYS,
            SERVER_NAMES_KEYS,
            SHADOWTLS_PASSWORD_KEYS,
            SHADOWTLS_HOST_KEYS,
        ] {
            for key in keys {
                assert!(MODELED_SECURITY_KEYS.contains(key), "{key}");
            }
        }
        let pin_a = "aa".repeat(32);
        let pin_b = "bb".repeat(32);
        let spki = "cc".repeat(32);
        // Stored under an alias, edited via the canonical
        // field: one canonical entry, no alias residue.
        let cur = json!({
            "type": "tls", "sni": "a.example.com",
            "cert_fingerprint": pin_a, "tls-pubkey-sha256": spki,
        });
        let out = merged_security(
            &json!({ "security": { "type": "tls", "sni": "a.example.com",
                                   "certFingerprint": pin_b } }),
            &cur,
        );
        assert_eq!(out["certFingerprint"], pin_b, "{out}");
        assert!(out.get("cert_fingerprint").is_none(), "{out}");
        // SPKI has no form field: absent from the payload it
        // is preserved, normalized to the canonical key.
        assert_eq!(out["certPublicKeyFingerprint"], spki, "{out}");
        assert!(out.get("tls-pubkey-sha256").is_none(), "{out}");
        // Clearing the form field clears every spelling; the
        // SPKI pin still survives the same edit.
        let out = merged_security(
            &json!({ "security": { "type": "tls", "sni": "a.example.com" } }),
            &cur,
        );
        for key in CERT_FINGERPRINT_KEYS {
            assert!(out.get(key).is_none(), "{key}: {out}");
        }
        assert_eq!(out["certPublicKeyFingerprint"], spki, "{out}");
        // A payload alias alone normalizes to canonical; an
        // equal canonical+alias pair collapses; a conflicting
        // pair stays verbatim for validation to reject.
        let out = merged_security(
            &json!({ "security": { "type": "tls", "pin-sha256": pin_a } }),
            &json!({ "type": "tls" }),
        );
        assert_eq!(out["certFingerprint"], pin_a, "{out}");
        assert!(out.get("pin-sha256").is_none(), "{out}");
        let out = merged_security(
            &json!({ "security": { "type": "tls",
                                   "certFingerprint": pin_a,
                                   "pcs": pin_a.to_uppercase() } }),
            &json!({ "type": "tls" }),
        );
        assert_eq!(out["certFingerprint"], pin_a, "{out}");
        assert!(out.get("pcs").is_none(), "{out}");
        let out = merged_security(
            &json!({ "security": { "type": "tls",
                                   "certFingerprint": pin_a,
                                   "pcs": pin_b } }),
            &json!({ "type": "tls" }),
        );
        assert_eq!(out["certFingerprint"], pin_a, "{out}");
        assert_eq!(out["pcs"], pin_b, "{out}");
        // Explicit SPKI clear removes every spelling and does
        // not resurrect the stored pin.
        let out = merged_security(
            &json!({ "security": { "type": "tls",
                                   "certPublicKeyFingerprint": null } }),
            &cur,
        );
        for key in CERT_PUBLIC_KEY_FINGERPRINT_KEYS {
            assert!(out.get(key).is_none(), "{key}: {out}");
        }
        // Create-path normalization: alias-only becomes
        // canonical for both pin groups.
        let mut sec = json!({
            "type": "tls", "certificate_sha256": pin_a,
            "certificate_public_key_sha256": spki,
        });
        normalize_security_pin_aliases(&mut sec);
        assert_eq!(sec["certFingerprint"], pin_a, "{sec}");
        assert_eq!(sec["certPublicKeyFingerprint"], spki, "{sec}");
        assert!(sec.get("certificate_sha256").is_none(), "{sec}");
        assert!(
            sec.get("certificate_public_key_sha256").is_none(),
            "{sec}"
        );
    }

    #[test]
    fn vless_encryption_reconcile_never_rotates_or_downgrades() {
        let dec = "mlkem768x25519plus.native.600s.server-key";
        let enc = "mlkem768x25519plus.native.0rtt.client-key";
        let pair = json!({ "decryption": dec, "encryption": enc });

        // Encryption-only edit matching the stored pair restores
        // the decryption instead of downgrading to plaintext.
        let mut s = json!({ "encryption": enc });
        assert!(!reconcile_vless_encryption(&mut s, Some(&pair)).unwrap());
        assert_eq!(s["decryption"], dec);
        assert_eq!(s["encryption"], enc);

        // Decryption-only edit of a decryption-only stock row keeps
        // the decryption and does not generate a new pair.
        let stock = json!({ "decryption": dec });
        let mut s = json!({ "decryption": dec });
        assert!(!reconcile_vless_encryption(&mut s, Some(&stock)).unwrap());
        assert_eq!(s, json!({ "decryption": dec }));

        // Decryption-only edit of a paired row restores the client half.
        let mut s = json!({ "decryption": dec });
        assert!(!reconcile_vless_encryption(&mut s, Some(&pair)).unwrap());
        assert_eq!(s["encryption"], enc);

        // Supplying the missing client half pairs it with the
        // stored decryption.
        let mut s = json!({ "encryption": enc });
        assert!(!reconcile_vless_encryption(&mut s, Some(&stock)).unwrap());
        assert_eq!(s["decryption"], dec);

        // A new decryption without its pair errors and is not
        // overwritten by the stored pair.
        let new_dec = "mlkem768x25519plus.native.600s.other-key";
        let mut s = json!({ "decryption": new_dec });
        let e = reconcile_vless_encryption(&mut s, Some(&pair)).unwrap_err();
        assert!(e.contains("缺少配对的 encryption"), "{e}");
        assert_eq!(s["decryption"], new_dec);
        assert!(s.get("encryption").is_none(), "{s}");
        // Same on create (no stored row to pair with).
        let mut s = json!({ "decryption": dec });
        assert!(reconcile_vless_encryption(&mut s, None).is_err());
        let mut s = json!({ "encryption": enc });
        assert!(reconcile_vless_encryption(&mut s, None).is_err());

        // decryption=none is off even with a stale client half and
        // the toggle set; the stale half is dropped.
        let mut s = json!({
            "decryption": "none", "encryption": enc, "vlessEncryption": true,
        });
        assert!(!reconcile_vless_encryption(&mut s, Some(&pair)).unwrap());
        assert_eq!(s, json!({ "decryption": "none" }));

        // Toggle/auto across an edit of a paired row keeps the pair
        // (no generation, no rotation).
        let mut s = json!({ "decryption": "auto" });
        assert!(!reconcile_vless_encryption(&mut s, Some(&pair)).unwrap());
        assert_eq!(s, pair);
        // Toggle on a decryption-only row keeps the decryption.
        let mut s = json!({ "vlessEncryption": true });
        assert!(!reconcile_vless_encryption(&mut s, Some(&stock)).unwrap());
        assert_eq!(s, stock);
        // Fresh auto with nothing stored is the generate shape.
        let mut s = json!({ "decryption": "auto" });
        assert!(reconcile_vless_encryption(&mut s, None).unwrap());
        // Bare flag in string/number spelling is the same
        // generate shape (not silently dropped to plaintext);
        // a malformed flag errors.
        for flag in [json!("true"), json!(1), json!("yes")] {
            let mut s = json!({ "vlessEncryption": flag });
            assert!(reconcile_vless_encryption(&mut s, None).unwrap());
            assert!(s.get("vlessEncryption").is_none(), "{s}");
        }
        let mut s = json!({ "vlessEncryption": "maybe" });
        assert!(reconcile_vless_encryption(&mut s, None).is_err());
        let mut s = json!({ "vlessEncryption": "false" });
        assert!(!reconcile_vless_encryption(&mut s, None).unwrap());
    }

    #[test]
    fn wireguard_conf_uses_unified_fields() {
        let client = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        let server = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
        let node = |settings: Value, extra: Value| ShareNode {
            id: 1,
            name: "wg".into(),
            protocol: "wireguard".into(),
            server: "wg.example.com".into(),
            port: 51820,
            settings,
            transport: json!({ "type": "udp" }),
            security: json!({}),
            extra,
            region: String::new(),
            tags: String::new(),
            remark: String::new(),
        };
        // Alias spellings + dual-stack bare addresses: each
        // address gains its own prefix, PSK/allowedIps/DNS/
        // keepalive all come from the stored fields.
        let conf = wireguard_client_conf(&node(
            json!({
                "peerPrivateKey": client, "publicKey": server,
                "peer-address": "10.66.66.2, fd00::2",
                "pre-shared-key": client,
                "allowed-ips": ["10.0.0.0/8", "fd00::/8"],
                "dnsServers": ["9.9.9.9"],
                "persistent-keepalive": 30,
                "mtu": 1280,
            }),
            json!({}),
        ));
        assert!(conf.contains("Address = 10.66.66.2/32, fd00::2/128"), "{conf}");
        assert!(conf.contains("DNS = 9.9.9.9"), "{conf}");
        assert!(conf.contains("MTU = 1280"), "{conf}");
        assert!(conf.contains(&format!("PresharedKey = {client}")), "{conf}");
        assert!(conf.contains("AllowedIPs = 10.0.0.0/8, fd00::/8"), "{conf}");
        assert!(conf.contains("PersistentKeepalive = 30"), "{conf}");
        assert!(conf.contains("Endpoint = wg.example.com:51820"), "{conf}");

        // Unset DNS/keepalive/PSK are omitted, never hardcoded.
        let conf = wireguard_client_conf(&node(
            json!({ "peerPrivateKey": client, "publicKey": server }),
            json!({}),
        ));
        assert!(conf.contains("Address = 10.0.0.2/32"), "{conf}");
        assert!(conf.contains("AllowedIPs = 0.0.0.0/0, ::/0"), "{conf}");
        assert!(!conf.contains("DNS ="), "{conf}");
        assert!(!conf.contains("PersistentKeepalive"), "{conf}");
        assert!(!conf.contains("PresharedKey"), "{conf}");

        // External node: privateKey is the client half and the
        // stored address list is the client interface address.
        let conf = wireguard_client_conf(&node(
            json!({
                "privateKey": client, "publicKey": server,
                "address": ["10.8.0.2", "fd00::2/128"],
                "presharedKey": server,
            }),
            json!({ "_external": true }),
        ));
        assert!(conf.contains(&format!("PrivateKey = {client}")), "{conf}");
        assert!(conf.contains("Address = 10.8.0.2/32, fd00::2/128"), "{conf}");
        assert!(conf.contains(&format!("PresharedKey = {server}")), "{conf}");

        // Invalid stored key: no conf rather than a broken one.
        let conf = wireguard_client_conf(&node(
            json!({ "peerPrivateKey": "bogus", "publicKey": server }),
            json!({}),
        ));
        assert!(conf.is_empty(), "{conf}");
    }

    #[test]
    fn residual_merge_case_and_modeled_aliases() {
        // Stored uppercase/alias transport type is the same
        // transport: unmodeled keys survive the edit.
        let merged = merged_transport(
            &json!({ "transport": { "type": "ws", "path": "/new" } }),
            r#"{"type":"WebSocket","path":"/old","customKnob":1}"#,
        );
        assert_eq!(merged["customKnob"], 1);
        assert_eq!(merged["path"], "/new");
        // Security missing type == none.
        let merged = merged_security(
            &json!({ "security": { "type": "none" } }),
            &json!({ "customKnob": 2 }),
        );
        assert_eq!(merged["customKnob"], 2);
        // Modeled alias tables cover every spelling the render
        // layer reads, so clearing a form field strips them.
        for key in [
            "geckoPassword",
            "salamander_password",
            "uploadBandwidth",
            "download_bandwidth",
            "heartbeat-interval",
        ] {
            assert!(MODELED_SETTINGS_KEYS.contains(&key), "{key}");
        }
        for key in [
            "insecure",
            "allowInsecure",
            "skip-cert-verify",
            "shadow_tls_handshake_port",
        ] {
            assert!(MODELED_SECURITY_KEYS.contains(&key), "{key}");
        }
        // Port numeric-string forms validate; garbage/fractional
        // values error instead of silently auto-allocating.
        assert!(validate_int_field(&json!({ "port": "8443" }), "port").is_ok());
        assert!(validate_int_field(&json!({ "port": 8443.0 }), "port").is_ok());
        assert!(validate_int_field(&json!({ "port": "" }), "port").is_ok());
        assert!(validate_int_field(&json!({ "port": "abc" }), "port").is_err());
        assert!(validate_int_field(&json!({ "port": 8443.9 }), "port").is_err());
        assert!(validate_int_field(&json!({ "port": true }), "port").is_err());
        // Rotation follows gecko/obfs-object/WG/shadowtls aliases.
        let mut settings = json!({
            "password": "old-pw", "geckoPassword": "old-obfs",
            "obfs": { "type": "gecko", "password": "old-obfs" }
        });
        let mut security = json!({ "type": "tls" });
        assert!(rotate_inbound_credentials("hysteria2", &mut settings, &mut security));
        assert_ne!(settings["geckoPassword"], "old-obfs");
        assert_eq!(settings["geckoPassword"], settings["obfsPassword"]);
        assert_eq!(settings["obfs"]["password"], settings["obfsPassword"]);
        let mut settings = json!({ "private-key": "old-sk" });
        let mut security = json!({
            "type": "shadowtls", "shadow_tls_password": "old-st"
        });
        assert!(rotate_inbound_credentials("wireguard", &mut settings, &mut security));
        assert_ne!(settings["private-key"], "old-sk");
        assert_eq!(settings["private-key"], settings["privateKey"]);
        assert_ne!(security["shadow_tls_password"], "old-st");
        assert_eq!(security["shadow_tls_password"], security["shadowTlsPassword"]);
    }

    #[test]
    fn external_host_validation_rejects_empty_and_wildcards() {
        assert!(validate_external_host("").is_err());
        assert!(validate_external_host("   ").is_err());
        assert!(validate_external_host("::").is_err());
        assert!(validate_external_host("0.0.0.0").is_err());
        assert_eq!(validate_external_host(" 1.2.3.4 ").unwrap(), "1.2.3.4");
        assert_eq!(
            validate_external_host("node.example.com").unwrap(),
            "node.example.com"
        );
    }
}
