//! xkcptun 加速隧道的控制面：生成 TOML、监管 xkcp_client/xkcp_server、采集监控状态。
//!
//! xkcptun 本体是 GPL-3.0 的独立二进位，不随 mwan4 打包。守护进程只负责：
//! 1. 依 UCI/JSON 配置生成 `/var/etc/xkcptun.toml`（权限 0600，内含预共享密钥）；
//! 2. 以 `-f` 前台模式启动并监管子进程，退出后按 `restart_delay_secs` 自动重启；
//! 3. 轮询 xkcptun 仅监听 127.0.0.1 的 JSON 监控端口，把状态写入
//!    `/tmp/xkcptun_status.json` 供 LuCI 单独页面显示。

use crate::config::{XkcptunConfig, XkcptunProxyType, XkcptunRole};
use serde::Serialize;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tokio::task::JoinHandle;

pub const STATUS_FILE: &str = "/tmp/xkcptun_status.json";
const STATUS_TMP_FILE: &str = "/tmp/xkcptun_status.json.tmp";
const STATUS_STALE_SECS: u64 = 6;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// 供 LuCI 读取的运行状态；`mon` 是 xkcptun 自己 `/json` 端点的原始 JSON。
#[derive(Serialize)]
struct Status<'a> {
    updated_at: u64,
    stale_after_secs: u64,
    enabled: bool,
    role: &'a str,
    state: &'a str,
    pid: Option<u32>,
    uptime_secs: u64,
    restarts: u64,
    last_error: Option<&'a str>,
    binary: &'a str,
    config_path: &'a str,
    listen: String,
    remote: String,
    mon_port: u16,
    mon: Option<&'a serde_json::Value>,
}

fn listen_label(cfg: &XkcptunConfig) -> String {
    format!("{}:{}", cfg.listen_addr, cfg.listen_port)
}

fn remote_label(cfg: &XkcptunConfig) -> String {
    match cfg.role {
        XkcptunRole::Client if !cfg.remote_addr.trim().is_empty() => {
            format!("{}:{}", cfg.remote_addr, cfg.remote_port)
        }
        _ => "-".to_string(),
    }
}

fn write_status(
    cfg: &XkcptunConfig,
    state: &str,
    pid: Option<u32>,
    uptime_secs: u64,
    restarts: u64,
    last_error: Option<&str>,
    mon: Option<&serde_json::Value>,
) {
    let binary = cfg.binary_path();
    let status = Status {
        updated_at: now_secs(),
        stale_after_secs: STATUS_STALE_SECS,
        enabled: cfg.enabled,
        role: cfg.role.as_str(),
        state,
        pid,
        uptime_secs,
        restarts,
        last_error,
        binary: &binary,
        config_path: &cfg.config_path,
        listen: listen_label(cfg),
        remote: remote_label(cfg),
        mon_port: cfg.mon_port,
        mon,
    };
    let Ok(json) = serde_json::to_string(&status) else {
        return;
    };
    let _ = std::fs::remove_file(STATUS_TMP_FILE);
    let write = || -> io::Result<()> {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(STATUS_TMP_FILE)?;
        file.write_all(json.as_bytes())?;
        drop(file);
        std::fs::rename(STATUS_TMP_FILE, STATUS_FILE)
    };
    if let Err(e) = write() {
        log::debug!("failed to write {STATUS_FILE}: {e}");
    }
}

fn toml_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// 生成 xkcptun 的 TOML。客户端用 `[[tunnel]]`；服务端只写全局监听参数。
pub fn build_toml(cfg: &XkcptunConfig) -> Result<String, String> {
    let mut out = String::new();
    out.push_str("[global]\n");
    out.push_str(&format!("syslog = {}\n", cfg.syslog));
    out.push_str(&format!("mon_port = {}\n", cfg.mon_port));
    out.push_str(&format!("key = {}\n", toml_string(&cfg.key)));
    out.push_str(&format!("mode = {}\n", toml_string(&cfg.mode)));
    out.push_str(&format!("mtu = {}\n", cfg.mtu));
    out.push_str(&format!("sndwnd = {}\n", cfg.sndwnd));
    out.push_str(&format!("rcvwnd = {}\n", cfg.rcvwnd));
    out.push_str(&format!("datashard = {}\n", cfg.datashard));
    out.push_str(&format!("parityshard = {}\n", cfg.parityshard));
    out.push_str(&format!("fec = {}\n", if cfg.fec { 1 } else { 0 }));
    out.push_str(&format!("sockbuf = {}\n", cfg.sockbuf));
    out.push_str(&format!("keepalive = {}\n", cfg.keepalive));

    match cfg.role {
        XkcptunRole::Client => {
            out.push_str(&format!(
                "remote_addr = {}\n",
                toml_string(&cfg.remote_addr)
            ));
            out.push_str(&format!("remote_port = {}\n", cfg.remote_port));
            out.push_str("\n[[tunnel]]\n");
            out.push_str(&format!("name = {}\n", toml_string(&cfg.tunnel_name)));
            out.push_str(&format!(
                "local_address = {}\n",
                toml_string(&cfg.listen_addr)
            ));
            out.push_str(&format!("local_port = {}\n", cfg.listen_port));
            match cfg.proxy_type {
                XkcptunProxyType::Socks5 => out.push_str("proxy_type = \"socks5\"\n"),
                XkcptunProxyType::Forward => {
                    out.push_str(&format!(
                        "target_addr = {}\n",
                        toml_string(&cfg.target_addr)
                    ));
                    out.push_str(&format!("target_port = {}\n", cfg.target_port));
                }
                XkcptunProxyType::Udp => {
                    out.push_str("proto = \"udp\"\n");
                    out.push_str(&format!(
                        "target_addr = {}\n",
                        toml_string(&cfg.target_addr)
                    ));
                    out.push_str(&format!("target_port = {}\n", cfg.target_port));
                }
            }
        }
        XkcptunRole::Server => {
            out.push_str(&format!(
                "local_address = {}\n",
                toml_string(&cfg.listen_addr)
            ));
            out.push_str(&format!("local_port = {}\n", cfg.listen_port));
        }
    }
    Ok(out)
}

fn write_config(path: &str, contents: &str) -> io::Result<()> {
    let path = Path::new(path);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("toml.tmp");
    let _ = std::fs::remove_file(&tmp);
    std::fs::write(&tmp, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)
}

async fn query_mon(port: u16) -> Option<serde_json::Value> {
    let request = b"GET /json HTTP/1.0\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    let connect = tokio::time::timeout(
        Duration::from_millis(800),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .ok()?
    .ok()?;
    let mut stream = connect;
    tokio::time::timeout(Duration::from_millis(800), stream.write_all(request))
        .await
        .ok()?
        .ok()?;
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut buf))
        .await
        .ok()?
        .ok()?;
    let body = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)?;
    serde_json::from_slice(&buf[body..]).ok()
}

/// 启动后台监管任务；即使配置关闭也会写一份 `state=disabled` 状态供 LuCI 显示。
pub fn spawn_supervisor(cfg: XkcptunConfig) -> JoinHandle<()> {
    tokio::spawn(async move { run(cfg).await })
}

async fn run(cfg: XkcptunConfig) {
    if !cfg.enabled {
        loop {
            write_status(&cfg, "disabled", None, 0, 0, None, None);
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
    if let Err(e) = cfg.validate() {
        log::error!("xkcptun config invalid: {e}");
        loop {
            write_status(&cfg, "error", None, 0, 0, Some(&e), None);
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
    let toml = match build_toml(&cfg) {
        Ok(toml) => toml,
        Err(e) => {
            log::error!("xkcptun config generation failed: {e}");
            loop {
                write_status(&cfg, "error", None, 0, 0, Some(&e), None);
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    };
    if let Err(e) = write_config(&cfg.config_path, &toml) {
        let msg = format!("cannot write {}: {e}", cfg.config_path);
        log::error!("xkcptun: {msg}");
        loop {
            write_status(&cfg, "error", None, 0, 0, Some(&msg), None);
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
    let binary = cfg.binary_path();
    let mut restarts = 0u64;
    write_status(&cfg, "starting", None, 0, 0, None, None);

    loop {
        if !Path::new(&binary).is_file() {
            let msg = format!("binary not found: {binary}");
            write_status(&cfg, "error", None, 0, restarts, Some(&msg), None);
            tokio::time::sleep(Duration::from_secs(10)).await;
            continue;
        }
        let spawned = Command::new(&binary)
            .arg("-c")
            .arg(&cfg.config_path)
            .arg("-f")
            .arg("-d")
            .arg(cfg.log_level.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .kill_on_drop(true)
            .spawn();
        let mut child = match spawned {
            Ok(child) => child,
            Err(e) => {
                let msg = format!("spawn {binary} failed: {e}");
                write_status(&cfg, "error", None, 0, restarts, Some(&msg), None);
                tokio::time::sleep(Duration::from_secs(cfg.restart_delay_secs.max(1))).await;
                continue;
            }
        };
        let pid = child.id();
        let started = Instant::now();
        write_status(&cfg, "running", pid, 0, restarts, None, None);
        let mut ticker = tokio::time::interval(Duration::from_secs(2));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let exit_error: Option<String> = loop {
            tokio::select! {
                wait = child.wait() => {
                    break Some(match wait {
                        Ok(status) => format!("xkcptun exited ({status})"),
                        Err(e) => format!("xkcptun wait failed: {e}"),
                    });
                }
                _ = ticker.tick() => {
                    let mon = query_mon(cfg.mon_port).await;
                    write_status(
                        &cfg,
                        "running",
                        pid,
                        started.elapsed().as_secs(),
                        restarts,
                        None,
                        mon.as_ref(),
                    );
                }
            }
        };
        restarts = restarts.saturating_add(1);
        write_status(
            &cfg,
            "restarting",
            None,
            0,
            restarts,
            exit_error.as_deref(),
            None,
        );
        tokio::time::sleep(Duration::from_secs(cfg.restart_delay_secs.max(1))).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_toml_client_socks5() {
        let cfg = XkcptunConfig {
            enabled: true,
            key: "k\"ey\\x".to_string(),
            remote_addr: "vps.example".to_string(),
            ..Default::default()
        };
        let toml = build_toml(&cfg).unwrap();
        assert!(toml.contains("key = \"k\\\"ey\\\\x\""));
        assert!(toml.contains("remote_addr = \"vps.example\""));
        assert!(toml.contains("remote_port = 9089"));
        assert!(toml.contains("proxy_type = \"socks5\""));
        assert!(!toml.contains("target_addr"));
    }

    #[test]
    fn test_toml_forward_and_udp() {
        let mut cfg = XkcptunConfig {
            key: "secret".to_string(),
            remote_addr: "vps.example".to_string(),
            proxy_type: XkcptunProxyType::Forward,
            target_addr: "127.0.0.1".to_string(),
            target_port: 8080,
            ..Default::default()
        };
        let toml = build_toml(&cfg).unwrap();
        assert!(toml.contains("target_addr = \"127.0.0.1\""));
        assert!(toml.contains("target_port = 8080"));

        cfg.proxy_type = XkcptunProxyType::Udp;
        cfg.target_port = 53;
        let toml = build_toml(&cfg).unwrap();
        assert!(toml.contains("proto = \"udp\""));
        assert!(toml.contains("target_port = 53"));
    }

    #[test]
    fn test_toml_server() {
        let cfg = XkcptunConfig {
            key: "secret".to_string(),
            role: XkcptunRole::Server,
            listen_port: 9089,
            ..Default::default()
        };
        let toml = build_toml(&cfg).unwrap();
        assert!(toml.contains("local_address = \"0.0.0.0\""));
        assert!(toml.contains("local_port = 9089"));
        assert!(!toml.contains("remote_addr"));
        assert!(!toml.contains("[[tunnel]]"));
    }

    #[test]
    fn test_validation_requires_key_and_remote() {
        assert!(XkcptunConfig::default().validate().is_ok());
        let missing = XkcptunConfig {
            enabled: true,
            ..Default::default()
        };
        assert!(missing.validate().is_err());
        let valid = XkcptunConfig {
            enabled: true,
            key: "secret".to_string(),
            remote_addr: "vps.example".to_string(),
            ..Default::default()
        };
        assert!(valid.validate().is_ok());
    }
}
