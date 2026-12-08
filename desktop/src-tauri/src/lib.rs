mod autostart;
mod child;
mod discord;
mod engine;
mod ipc;
mod ping;
mod settings;
mod tray;

use engine::Engine;
use serde::Serialize;
use serde_json::{json, Value};
use std::{path::PathBuf, sync::{RwLock, atomic::{AtomicBool,Ordering}}, time::{Duration,SystemTime,UNIX_EPOCH}};
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_opener::OpenerExt;
use tokio::sync::Mutex;

type Action = Result<(),String>;

#[derive(Clone,Copy,PartialEq,Eq,Serialize)]
#[serde(rename_all="lowercase")]
pub enum Phase { Stopped, Starting, Running, Stopping, Error }

const PRESETS: [(&str,bool);3] = [("record_and_sni",true),("sni_middle",true),("first_byte",false)];

/// Runtime-only strategy fallback for the current engine run. Never persisted to settings.
#[derive(Default)]
struct Fallback { switches: u8, failures: u8 }

impl Fallback {
    /// `reachable` is `None` when the Discord TCP probe was not measured on this poll.
    fn observe(&mut self, enabled: bool, discord: bool, reachable: Option<bool>) -> bool {
        if !enabled || !discord || reachable == Some(true) { self.failures = 0; return false; }
        if reachable != Some(false) { return false; }
        self.failures = self.failures.saturating_add(1);
        self.due()
    }
    fn due(&self) -> bool { self.switches < 2 && self.failures >= 8 }
    fn switched(&mut self) { self.switches += 1; self.failures = 0; }
}

fn next_strategy(current: &Value) -> (&'static str,bool) {
    let index = PRESETS.iter().position(|(s,r)|current["split_mode"] == *s && current["reverse_order"] == *r).unwrap_or(0);
    PRESETS[(index+1)%PRESETS.len()]
}

struct Runtime {
    files: settings::Files,
    resources: PathBuf,
    prefs: Value,
    phase: Phase,
    child: Option<Engine>,
    status: Value,
    error: String,
    warning: String,
    ping: Option<u64>,
    polls: u64,
    revision: u64,
    /// Bumped whenever the engine child or lifecycle phase changes; stale I/O results are discarded.
    generation: u64,
    fallback: Fallback,
    /// Active runtime-only fallback strategy (split_mode, reverse_order).
    strategy: Option<(&'static str,bool)>,
}

struct Shared {
    /// Short-lived state lock. Never held across IPC, ping or blocking work.
    runtime: Mutex<Runtime>,
    /// Serializes user operations (start, stop, save, quit) and fallback switches.
    ops: Mutex<()>,
    latest: RwLock<Value>,
    loaded: AtomicBool,
    hide_notified: AtomicBool,
    quitting: AtomicBool,
    finished: AtomicBool,
}

impl Runtime {
    fn snapshot(&self) -> Value {
        let mut value = self.status.clone();
        if value.get("ok").is_none() {
            value["ok"] = json!(self.phase != Phase::Error);
            value["engine_version"] = json!("1.0.0");
            value["mode"] = self.prefs["engine"]["mode"].clone();
            value["ipv6"] = self.prefs["engine"]["ipv6"].clone();
            value["network_filter"] = json!("");
            value["last_error"] = json!("");
            value["last_warning"] = json!("");
            value["flows"] = json!([]);
            if value["processes"].is_null() { value["processes"] = json!([]); }
            value["config"] = json!({
                "dns_fix":self.prefs["engine"]["dns_fix"],
                "split_mode":self.prefs["tcp_strategy"]["split_mode"],
                "reverse_order":self.prefs["tcp_strategy"]["reverse_order"],
                "tcp_enabled":self.prefs["tcp_strategy"]["enabled"],
                "target_ports":self.prefs["tcp_strategy"]["target_ports"],
                "quic_strategy":self.prefs["quic_strategy"]["mode"],
            });
            for name in ["windivert_version_major","windivert_version_minor","uptime_ms","active_discord_processes",
                "active_discord_flows","active_discord_tcp_flows","active_discord_udp_flows","active_discord_ipv4_flows",
                "active_discord_ipv6_flows","active_non_discord_flows","socket_events_total","flow_events_total",
                "packets_seen_total","packets_discord_seen","packets_non_discord_passthrough","packets_unknown_passthrough",
                "packets_invalid_passthrough","packets_modified","packets_non_discord_modified","tls_client_hellos_detected",
                "tcp_packets_segmented","tcp_segments_injected","quic_packets_dropped_discord","bytes_discord_out",
                "bytes_discord_in","pending_enqueued","pending_hit_discord","pending_hit_non_discord","pending_timeout_passthrough",
                "pending_overflow_passthrough","dns_queries_seen","dns_queries_fixed","dns_doh_failures","dns_cache_hits"] {
                if value["stats"][name].is_null() { value["stats"][name] = json!(0); }
            }
        }
        if let Some(ms) = self.ping { value["stats"]["ping_ms"] = json!(ms); }
        value["engine_state"] = json!(self.phase);
        value["running"] = json!(self.phase == Phase::Running);
        value["ui_error"] = json!(self.error);
        value["ui_warning"] = json!(self.warning);
        value["ping_ms"] = json!(self.ping);
        value["settings"] = self.prefs.clone();
        value["revision"] = json!(self.revision);
        value["timestamp_epoch"] = json!(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64());
        value
    }

    fn publish(&mut self, app: &AppHandle) {
        self.revision = self.revision.saturating_add(1);
        let snapshot = self.snapshot();
        *app.state::<Shared>().latest.write().unwrap_or_else(|e|e.into_inner()) = snapshot.clone();
        let _ = app.emit("status",snapshot);
    }

    fn transition(&mut self, app: &AppHandle, phase: Phase) {
        self.phase = phase;
        let message = match phase {
            Phase::Stopped=>"Motor kapalı.", Phase::Starting=>"Motor başlatılıyor.", Phase::Running=>"Motor hazır.",
            Phase::Stopping=>"Motor durduruluyor.", Phase::Error=>self.error.as_str(),
        };
        self.files.log(if phase == Phase::Error {"ERROR"} else {"INFO"},message,&self.prefs);
        self.publish(app);
        tray::update(app,phase);
    }

    fn bump(&mut self) { self.generation = self.generation.wrapping_add(1); }

    /// Persisted settings plus the runtime-only fallback strategy.
    fn effective(&self) -> Value {
        let mut value = self.prefs.clone();
        if let Some((mode,reverse)) = self.strategy {
            value["tcp_strategy"]["split_mode"] = json!(mode);
            value["tcp_strategy"]["reverse_order"] = json!(reverse);
        }
        value
    }
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T,String> + Send + 'static) -> Result<T,String> {
    tauri::async_runtime::spawn_blocking(work).await.map_err(|e| e.to_string())?
}

/// Caller must hold `Shared::ops`.
async fn start_op(app: &AppHandle, launch_discord: bool) -> Action {
    let state = app.state::<Shared>();
    let (resources, log_file, prefs) = {
        let mut rt = state.runtime.lock().await;
        if rt.child.is_some() { return Ok(()); }
        rt.error.clear();
        rt.warning.clear();
        rt.ping = None;
        rt.polls = 0;
        rt.status = json!({});
        rt.fallback = Fallback::default();
        rt.strategy = None;
        rt.bump();
        rt.transition(app,Phase::Starting);
        let log_file = rt.files.log_file("engine.log").map_err(|e| format!("Motor günlük dosyası kullanılamıyor: {e}"));
        (rt.resources.clone(), log_file, rt.prefs.clone())
    };
    let result = async {
        // On any error the engine is dropped here, closing its job handle (kills the process).
        let child = Engine::spawn(&resources,&log_file?,&prefs)?;
        child.ready().await?;
        child.configure(&prefs).await?;
        Ok::<Engine,String>(child)
    }.await;
    {
        let mut rt = state.runtime.lock().await;
        rt.bump();
        match result {
            Ok(child) => {
                rt.child = Some(child);
                rt.transition(app,Phase::Running);
            }
            Err(e) => {
                rt.error = e.clone();
                rt.transition(app,Phase::Error);
                return Err(e);
            }
        }
    }
    if launch_discord && prefs["general"]["launch_discord_on_start"] == true && !state.quitting.load(Ordering::Acquire) {
        let launched = blocking(move || discord::detect(&prefs).and_then(|list| if list.is_empty() { discord::launch() } else { Ok(()) })).await;
        if let Err(e) = launched {
            let mut rt = state.runtime.lock().await;
            rt.warning = e;
            rt.publish(app);
        }
    }
    Ok(())
}

/// Caller must hold `Shared::ops`.
async fn stop_op(app: &AppHandle, apply_action: bool) -> Action {
    let state = app.state::<Shared>();
    let (child, policy, prefs) = {
        let mut rt = state.runtime.lock().await;
        let Some(child) = rt.child.take() else { return Ok(()); };
        rt.bump();
        rt.transition(app,Phase::Stopping);
        let policy = rt.prefs["general"]["on_stop_discord_action"].as_str().unwrap_or("keep").to_owned();
        (child, policy, rt.prefs.clone())
    };
    // The engine is consumed: even when the graceful stop fails its job handle is closed, killing it.
    let result = child.stop(apply_action && policy == "reset_connections").await;
    let closed = if result.is_ok() && apply_action && policy == "close_discord" {
        blocking(move || discord::close(&prefs)).await.err()
    } else { None };
    let mut rt = state.runtime.lock().await;
    rt.bump();
    rt.status = json!({});
    rt.ping = None;
    rt.strategy = None;
    if let Err(e) = result {
        rt.error = format!("Motor düzgün durdurulamadı ve zorla kapatıldı: {e}");
        rt.transition(app,Phase::Error);
        return Err(rt.error.clone());
    }
    rt.error.clear();
    rt.warning = closed.unwrap_or_default();
    rt.transition(app,Phase::Stopped);
    Ok(())
}

/// Caller must hold `Shared::ops`.
async fn save_op(app: &AppHandle, next: Value) -> Action {
    let state = app.state::<Shared>();
    let enabled = next["general"]["start_with_windows"] == true;
    let (previous, dir) = {
        let rt = state.runtime.lock().await;
        (rt.prefs["general"]["start_with_windows"] == true, rt.files.dir.clone())
    };
    let task_dir = dir.clone();
    blocking(move || autostart::configure(enabled,&task_dir)).await?;
    let saved = state.runtime.lock().await.files.save(&next);
    if let Err(e) = saved {
        if previous != enabled { blocking(move || autostart::configure(previous,&dir)).await?; }
        return Err(e.to_string());
    }
    let (restart, pipe, effective) = {
        let mut guard = state.runtime.lock().await;
        let rt = &mut *guard;
        let restart = rt.child.as_ref().is_some_and(|child| child.requires_restart(&next));
        // An explicit strategy change or disabling auto-fallback drops the runtime-only override.
        let drop_override = rt.prefs["tcp_strategy"] != next["tcp_strategy"] || next["general"]["auto_fallback"] != true;
        if drop_override && rt.strategy.take().is_some() { rt.warning.clear(); }
        rt.prefs = next;
        rt.files.log("INFO","Ayarlar kaydedildi.",&rt.prefs);
        rt.publish(app);
        (restart, rt.child.as_ref().map(Engine::pipe), rt.effective())
    };
    if restart {
        stop_op(app,false).await?;
        // A settings restart is not an app start: never re-run launch_discord_on_start.
        if !state.quitting.load(Ordering::Acquire) { start_op(app,false).await?; }
    } else if let Some(pipe) = pipe {
        if let Err(e) = engine::configure(&pipe,&effective).await {
            let mut rt = state.runtime.lock().await;
            rt.warning = format!("Ayarlar kaydedildi. Motor ayarları uygulayamadı: {e}");
            rt.publish(app);
            return Err(rt.warning.clone());
        }
    }
    Ok(())
}

/// Applies one runtime-only fallback switch. Skipped when a user operation holds `ops`.
async fn fallback(app: &AppHandle, generation: u64) {
    let state = app.state::<Shared>();
    let Ok(_ops) = state.ops.try_lock() else { return; };
    if state.quitting.load(Ordering::Acquire) { return; }
    let (pipe, next, strategy) = {
        let mut rt = state.runtime.lock().await;
        if rt.generation != generation || rt.phase != Phase::Running || !rt.fallback.due() { return; }
        let Some(pipe) = rt.child.as_ref().map(Engine::pipe) else { return; };
        let mut next = rt.effective();
        let strategy = next_strategy(&next["tcp_strategy"]);
        next["tcp_strategy"]["split_mode"] = json!(strategy.0);
        next["tcp_strategy"]["reverse_order"] = json!(strategy.1);
        // Counted before the attempt so a failing engine cannot cause unbounded retries.
        rt.fallback.switched();
        (pipe, next, strategy)
    };
    let result = engine::configure(&pipe,&next).await;
    let mut guard = state.runtime.lock().await;
    let rt = &mut *guard;
    if rt.generation != generation { return; }
    match result {
        Ok(()) => {
            rt.strategy = Some(strategy);
            rt.warning = format!("Yedek bağlantı stratejisi devrede ({}).",strategy.0);
            rt.files.log("INFO",&rt.warning,&rt.prefs);
        }
        Err(e) => {
            rt.warning = format!("Yedek bağlantı stratejisi uygulanamadı: {e}");
            rt.files.log("WARNING",&rt.warning,&rt.prefs);
        }
    }
    rt.publish(app);
}

/// Local Discord detection when no engine status is available.
async fn detect_local(app: &AppHandle) {
    let state = app.state::<Shared>();
    let (generation, prefs) = {
        let mut rt = state.runtime.lock().await;
        if matches!(rt.phase,Phase::Starting|Phase::Stopping) { return; }
        rt.status = json!({});
        rt.ping = None;
        if rt.prefs["general"]["auto_detect_discord"] != true { rt.publish(app); return; }
        (rt.generation, rt.prefs.clone())
    };
    let found = blocking(move || discord::detect(&prefs)).await;
    let mut rt = state.runtime.lock().await;
    if rt.generation != generation || matches!(rt.phase,Phase::Starting|Phase::Stopping) { return; }
    match found {
        Ok(local) => {
            rt.status["stats"] = json!({"active_discord_processes":local.len()});
            rt.status["processes"] = json!(local);
        }
        Err(e) => rt.warning = format!("Discord durumu okunamadı: {e}"),
    }
    rt.publish(app);
}

/// One status poll. The runtime lock is only held for snapshots and applying results.
async fn poll(app: &AppHandle) {
    let state = app.state::<Shared>();
    let probe = {
        let mut guard = state.runtime.lock().await;
        let rt = &mut *guard;
        if matches!(rt.phase,Phase::Starting|Phase::Stopping) { return; }
        match rt.child.as_ref().map(Engine::exited) {
            Some(Ok(Some(exit))) => {
                rt.child = None;
                rt.bump();
                rt.status = json!({});
                rt.ping = None;
                rt.strategy = None;
                rt.error = exit;
                rt.transition(app,Phase::Error);
                None
            }
            Some(Err(e)) => { rt.error = e; rt.publish(app); return; }
            Some(Ok(None)) if rt.phase == Phase::Running => {
                let measure = rt.ping.is_none() || rt.polls.wrapping_add(1) % 3 == 0;
                rt.child.as_ref().map(|child| (rt.generation, child.pipe(), measure))
            }
            _ => None,
        }
    };
    if let Some((generation, pipe, measure)) = probe {
        let live = pipe.request(json!({"cmd":"get_status"})).await;
        let measured = if live.is_ok() && measure { Some(ping::measure().await) } else { None };
        let mut guard = state.runtime.lock().await;
        let rt = &mut *guard;
        if rt.generation != generation || rt.phase != Phase::Running || rt.child.is_none() { return; }
        match live {
            Ok(live) => {
                rt.error.clear();
                rt.polls = rt.polls.wrapping_add(1);
                if let Some(ms) = measured { rt.ping = ms; }
                let discord = live["stats"]["active_discord_processes"].as_u64().unwrap_or(0) > 0;
                let enabled = rt.prefs["general"]["auto_fallback"] == true;
                let due = rt.fallback.observe(enabled,discord,measured.map(|ms| ms.is_some()));
                rt.status = live;
                rt.publish(app);
                drop(guard);
                if due { fallback(app,generation).await; }
                return;
            }
            Err(e) => {
                let message = format!("Motor durumu alınamadı: {e}");
                if rt.error != message { rt.files.log("WARNING",&message,&rt.prefs); }
                rt.error = message;
            }
        }
    }
    detect_local(app).await;
}

#[tauri::command]
fn get_state(app: AppHandle) -> Value {
    app.state::<Shared>().latest.read().unwrap_or_else(|e|e.into_inner()).clone()
}

#[tauri::command]
fn ui_ready(app: AppHandle) {
    let shared = app.state::<Shared>();
    if shared.loaded.swap(true,Ordering::AcqRel) { return; }
    let minimized = std::env::args_os().any(|arg|arg == "--minimized") &&
        get_state(app.clone())["settings"]["general"]["start_minimized"] == true;
    if !minimized { tray::show(&app); }
}

async fn lifecycle(app: AppHandle, start: Option<bool>) -> Action {
    let state = app.state::<Shared>();
    let previous = get_state(app.clone());
    if start.is_none() && matches!(previous["engine_state"].as_str(),Some("starting"|"stopping")) { return Ok(()); }
    let _ops = state.ops.lock().await;
    if state.quitting.load(Ordering::Acquire) { return Ok(()); }
    let start = {
        let rt = state.runtime.lock().await;
        if start.is_none() && previous["engine_state"] != json!(rt.phase) { return Ok(()); }
        start.unwrap_or(rt.child.is_none())
    };
    if start { start_op(&app,true).await } else { stop_op(&app,true).await }
}
#[tauri::command]
async fn start_engine(app: AppHandle) -> Action { lifecycle(app,Some(true)).await }
#[tauri::command]
async fn stop_engine(app: AppHandle) -> Action { lifecycle(app,Some(false)).await }
#[tauri::command]
async fn toggle(app: AppHandle) -> Action { lifecycle(app,None).await }

#[tauri::command]
async fn save_settings(app: AppHandle, settings: Value) -> Action {
    let state = app.state::<Shared>();
    let _ops = state.ops.lock().await;
    if state.quitting.load(Ordering::Acquire) { return Err("Uygulama kapanıyor.".into()); }
    save_op(&app,settings::normalize(&settings)).await
}
#[tauri::command]
async fn reset_settings(app: AppHandle) -> Action { save_settings(app,settings::defaults()).await }

#[tauri::command]
async fn launch_discord(app: AppHandle) -> Action {
    let state = app.state::<Shared>();
    if state.quitting.load(Ordering::Acquire) { return Ok(()); }
    let prefs = state.runtime.lock().await.prefs.clone();
    // Update.exe --processStart also brings an already running Discord to the front,
    // so launch unconditionally instead of silently skipping a stuck instance.
    let _ = prefs;
    blocking(discord::launch).await
}
#[tauri::command]
async fn repair_discord(app: AppHandle) -> Action {
    let state = app.state::<Shared>();
    if state.quitting.load(Ordering::Acquire) { return Ok(()); }
    let prefs = state.runtime.lock().await.prefs.clone();
    blocking(move || discord::repair(&prefs)).await
}
#[tauri::command]
async fn open_logs_folder(app: AppHandle) -> Action {
    let logs = app.state::<Shared>().runtime.lock().await.files.logs.clone();
    app.opener().open_path(logs.to_string_lossy(),None::<&str>).map_err(|e|e.to_string())
}
#[tauri::command]
fn open_github(app: AppHandle) -> Action {
    app.opener().open_url("https://github.com/SametDrs",None::<&str>).map_err(|e|e.to_string())
}

fn begin_quit(app: &AppHandle) {
    if app.state::<Shared>().quitting.swap(true,Ordering::AcqRel) { return; }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app.state::<Shared>();
        let ops = state.ops.lock().await;
        if stop_op(&app,true).await.is_err() {
            state.quitting.store(false,Ordering::Release);
            drop(ops);
            tray::show(&app);
            return;
        }
        state.finished.store(true,Ordering::Release);
        drop(ops);
        app.exit(0);
    });
}
#[tauri::command]
fn quit_app(app: AppHandle) { begin_quit(&app); }

pub fn run() {
    let application = tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app,_,_|tray::show(app)))
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            let mut files = settings::Files::new()?;
            let (prefs,warning) = files.load();
            let connect = prefs["general"]["auto_connect_on_start"] == true;
            files.log("INFO","SDPI başlatıldı.",&prefs);
            let runtime = Runtime { files,resources:app.path().resource_dir()?,prefs,phase:Phase::Stopped,child:None,
                status:json!({}),error:String::new(),warning,ping:None,polls:0,revision:0,generation:0,
                fallback:Fallback::default(),strategy:None };
            app.manage(Shared {latest:RwLock::new(runtime.snapshot()),runtime:Mutex::new(runtime),ops:Mutex::new(()),
                loaded:false.into(),hide_notified:false.into(),quitting:false.into(),finished:false.into()});
            tray::install(app.handle())?;
            let app = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                if connect { let _ = start_engine(app.clone()).await; }
                let mut timer = tokio::time::interval(Duration::from_secs(1));
                timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    timer.tick().await;
                    let state = app.state::<Shared>();
                    if state.finished.load(Ordering::Acquire) { break; }
                    if state.quitting.load(Ordering::Acquire) { continue; }
                    poll(&app).await;
                }
            });
            Ok(())
        })
        .on_window_event(|window,event| {
            if let tauri::WindowEvent::CloseRequested {api,..} = event {
                api.prevent_close();
                let app = window.app_handle();
                if get_state(app.clone())["settings"]["general"]["minimize_to_tray"] == true {
                    if window.hide().is_ok() && !app.state::<Shared>().hide_notified.swap(true, Ordering::AcqRel) {
                        let _ = tray::first_hide_notification();
                    }
                } else { begin_quit(app); }
            }
        })
        .invoke_handler(tauri::generate_handler![get_state,ui_ready,start_engine,stop_engine,toggle,save_settings,
            reset_settings,launch_discord,repair_discord,open_logs_folder,open_github,quit_app])
        .build(tauri::generate_context!());
    match application {
        Ok(app) => app.run(|app,event| {
            if let tauri::RunEvent::ExitRequested {api,..} = event {
                if !app.state::<Shared>().finished.load(Ordering::Acquire) {
                    api.prevent_exit();
                    begin_quit(app);
                }
            }
        }),
        Err(e) => eprintln!("SDPI başlatılamadı: {e}"),
    }
}
