use crate::{autostart, child::Child, ipc::Pipe};
use serde_json::{json, Value};
use std::{path::Path, process::Command, sync::Arc, time::Duration};
use tokio::time::{sleep, timeout_at, Instant};

pub struct Engine {
    child: Child,
    pipe: Arc<Pipe>,
    launch_config: Value,
}

impl Engine {
    pub fn spawn(resources: &Path, log_file: &Path, settings: &Value) -> Result<Self,String> {
        let mut dir = resources.join("engine");
        if cfg!(debug_assertions) && !dir.join("sdpi-engine.exe").is_file() {
            dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../engine");
        }
        for file in ["sdpi-engine.exe","WinDivert.dll","WinDivert64.sys"] {
            if !dir.join(file).is_file() { return Err(format!("Motor dosyası bulunamadı: {file}")); }
        }
        let mut cmd = Command::new(dir.join("sdpi-engine.exe"));
        let pid = std::process::id();
        let mode = settings["engine"]["mode"].as_str().unwrap_or("active");
        cmd.arg(match mode { "observe_divert"=>"--observe-divert","observe_sniff"=>"--observe-sniff",_=>"--active" })
            .args(["--ipc","--quiet","--pipe-name"]).arg(format!("SDPI.Engine.{pid}"))
            .arg("--gui-pid").arg(pid.to_string()).arg("--log-file").arg(log_file);
        if let Some(sid) = autostart::current_sid() { cmd.arg("--client-sid").arg(sid); }
        if settings["engine"]["ipv6"] == false { cmd.arg("--no-ipv6"); }
        if settings["engine"]["dns_fix"] == false { cmd.arg("--no-dns-fix"); }
        if settings["general"]["on_stop_discord_action"] == "reset_connections" { cmd.arg("--reset-discord-on-stop"); }
        if mode == "active" {
            cmd.arg("--split-mode").arg(settings["tcp_strategy"]["split_mode"].as_str().unwrap_or("record_and_sni"))
                .arg(if settings["tcp_strategy"]["reverse_order"] == true { "--reverse-frag" } else { "--no-reverse-frag" })
                .arg("--fake").arg(settings["engine"]["fake_mode"].as_str().unwrap_or("off"))
                .arg("--discord-quic").arg(settings["quic_strategy"]["mode"].as_str().unwrap_or("observe"));
        }
        let child = Child::spawn(&cmd,&dir).map_err(|e| format!("Motor başlatılamadı: {e}"))?;
        Ok(Self {
            pipe: Arc::new(Pipe::new(child.pid)),
            child,
            launch_config: settings["engine"].clone(),
        })
    }

    pub fn requires_restart(&self, settings: &Value) -> bool {
        ["ipv6", "dns_fix", "mode", "fake_mode"].iter().any(|key| self.launch_config[key] != settings["engine"][key])
    }

    pub fn exited(&self) -> Result<Option<String>, String> {
        self.child.exit_code().map(|exit| exit.map(|code|format!("Motor kapandı ({code})."))).map_err(|e|e.to_string())
    }

    pub async fn ready(&self) -> Result<(),String> {
        let deadline = Instant::now() + Duration::from_secs(8);
        let mut last = String::new();
        while Instant::now() < deadline {
            if let Some(error) = self.exited()? { return Err(error); }
            match timeout_at(deadline,self.pipe.request(json!({"cmd":"ping"}))).await {
                Ok(Ok(reply)) if reply["running"] == true => return Ok(()),
                Ok(Err(e)) => last = e,
                Err(_) => break,
                _ => {}
            }
            tokio::time::sleep_until(deadline.min(Instant::now() + Duration::from_millis(100))).await;
        }
        Err(format!("Motor sekiz saniye içinde hazır olmadı. {last}"))
    }

    pub fn pipe(&self) -> Arc<Pipe> { self.pipe.clone() }

    pub async fn configure(&self, settings: &Value) -> Result<(),String> { configure(&self.pipe,settings).await }

    /// Consumes the engine: on every exit path the job handle is closed, which kills the process.
    pub async fn stop(self, reset: bool) -> Result<(),String> {
        if self.exited()?.is_some() { return Ok(()); }
        let _ = self.pipe.request(json!({"cmd":"shutdown","reset_discord_connections":reset})).await;
        let deadline = Instant::now() + Duration::from_millis(3500);
        while Instant::now() < deadline {
            if self.exited()?.is_some() { return Ok(()); }
            sleep(Duration::from_millis(50)).await;
        }
        let Engine { child, .. } = self;
        tauri::async_runtime::spawn_blocking(move || child.kill()).await.map_err(|e| e.to_string())?.map_err(|e| e.to_string())
    }
}

pub async fn configure(pipe: &Pipe, settings: &Value) -> Result<(),String> {
    pipe.request(json!({"cmd":"update_config","tcp_enabled":settings["tcp_strategy"]["enabled"],
        "split_mode":settings["tcp_strategy"]["split_mode"],"reverse_order":settings["tcp_strategy"]["reverse_order"],
        "quic_strategy":settings["quic_strategy"]["mode"],
        "reset_discord_on_stop":settings["general"]["on_stop_discord_action"]=="reset_connections"})).await.map(|_|())
}

