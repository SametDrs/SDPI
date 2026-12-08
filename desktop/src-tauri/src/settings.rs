use serde_json::{json, Value};
use std::{collections::{BTreeSet,VecDeque}, ffi::{OsString,c_void}, fs, io::{self, Read, Write},
    os::windows::{ffi::{OsStrExt,OsStringExt}, fs::{MetadataExt,OpenOptionsExt}, io::AsRawHandle},
    path::{Path,PathBuf}, ptr::null_mut, time::{SystemTime, UNIX_EPOCH}};
use windows::{core::{BOOL,GUID,PCWSTR}, Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, ERROR_SUCCESS, HANDLE, HLOCAL, LocalFree},
    Security::{ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, WinBuiltinAdministratorsSid, WinLocalSystemSid,
        Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SetSecurityInfo}},
    Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL, WRITE_DAC},
    System::Com::CoTaskMemFree,
    UI::Shell::{FOLDERID_ProgramData, FOLDERID_RoamingAppData, KF_FLAG_DEFAULT, SHGetKnownFolderPath},
}};

pub fn defaults() -> Value {
    json!({
        "schema_version": 1,
        "general": {"start_with_windows":false, "start_minimized":false, "auto_connect_on_start":false,
            "minimize_to_tray":false, "auto_fallback":true, "auto_detect_discord":true,
            "launch_discord_on_start":false, "on_stop_discord_action":"reset_connections",
            "log_level":"INFO", "auto_health_check":true, "diagnostics_mode":false},
        "process_match":{"install_roots":[r"%LOCALAPPDATA%\Discord",r"%LOCALAPPDATA%\DiscordPTB",r"%LOCALAPPDATA%\DiscordCanary"],
            "required_signer":"Discord Inc.", "verify_signature":true},
        "engine":{"mode":"active", "pending_queue_timeout_ms":75,"pending_queue_max_packets":256,
            "flow_idle_timeout_s":120,"ipv6":true,"dns_fix":true,"fake_mode":"badseq"},
        "tcp_strategy":{"enabled":true,"target_ports":[443,2053,2083,2087,2096,8443],
            "split_mode":"record_and_sni","reverse_order":true},
        "udp_strategy":{"mode":"observe"}, "quic_strategy":{"mode":"drop_discord_quic_443"}
    })
}

pub fn normalize(raw: &Value) -> Value {
    let mut out = defaults();
    for group in ["general","process_match","engine","tcp_strategy"] {
        if let Some(fields) = out[group].as_object_mut() {
            for (key, field) in fields {
                if field.is_boolean() {
                    if let Some(v) = raw[group][key].as_bool() { *field = json!(v); }
                }
            }
        }
    }
    for (group,key,allowed) in [
        ("general","on_stop_discord_action",&["reset_connections","keep","close_discord"][..]),
        ("general","log_level",&["DEBUG","INFO","WARNING","ERROR"]),
        ("engine","mode",&["active","observe_divert","observe_sniff"]),
        ("engine","fake_mode",&["off","badseq","badsum","ttl"]),
        ("tcp_strategy","split_mode",&["record_and_sni","sni_middle","first_byte"]),
        ("quic_strategy","mode",&["observe","drop_discord_quic_443"]),
    ] {
        let input = raw[group][key].as_str().unwrap_or("");
        let upper = input.to_ascii_uppercase();
        let canonical = match (group,key,input) {
            ("general","log_level",_) => upper.as_str(),
            ("engine",_,"observe") => "observe_divert",
            ("tcp_strategy",_,"record-sni") => "record_and_sni",
            ("tcp_strategy",_,"sni") => "sni_middle",
            ("tcp_strategy",_,"first") => "first_byte",
            ("quic_strategy",_,"disable") => "drop_discord_quic_443",
            _ => input,
        };
        if allowed.contains(&canonical) { out[group][key] = json!(canonical); }
    }
    for (key,min,max) in [("pending_queue_timeout_ms",10,500),("pending_queue_max_packets",16,4096),("flow_idle_timeout_s",15,3600)] {
        if let Some(n) = raw["engine"][key].as_i64() { out["engine"][key] = json!(n.clamp(min,max)); }
    }
    if let Some(roots) = raw["process_match"]["install_roots"].as_array() {
        let roots: Vec<_> = roots.iter().filter_map(Value::as_str).map(str::trim).filter(|v| !v.is_empty()).take(16).collect();
        if !roots.is_empty() { out["process_match"]["install_roots"] = json!(roots); }
    }
    if let Some(name) = raw["process_match"]["required_signer"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
        out["process_match"]["required_signer"] = json!(name);
    }
    if let Some(ports) = raw["tcp_strategy"]["target_ports"].as_array() {
        let sorted: BTreeSet<_> = ports.iter().filter_map(Value::as_u64).filter(|n| (1..=65535).contains(n)).collect();
        if !sorted.is_empty() { out["tcp_strategy"]["target_ports"] = json!(sorted.into_iter().take(16).collect::<Vec<_>>()); }
    }
    out
}

// SYSTEM and Administrators only, protected from the parent's (user-writable) inherited ACEs.
const ADMIN_ONLY: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
const MAX_SETTINGS: u64 = 1024 * 1024;

struct LocalMemory(*mut c_void);
impl Drop for LocalMemory {
    fn drop(&mut self) { if !self.0.is_null() { unsafe { LocalFree(Some(HLOCAL(self.0))); } } }
}

fn refused(path: &Path) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, format!("Güvensiz yol reddedildi: {}", path.display()))
}

fn known_folder(id: &GUID) -> io::Result<PathBuf> {
    let raw = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) }?;
    let path = PathBuf::from(OsString::from_wide(unsafe { raw.as_wide() }));
    unsafe { CoTaskMemFree(Some(raw.0.cast_const().cast())); }
    if path.is_absolute() { Ok(path) } else { Err(io::Error::other("Sistem klasörü bulunamadı.")) }
}

/// Fails when `path` is a reparse point (symlink, junction, mount point). A missing path is allowed.
pub fn plain(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 => Err(refused(path)),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Creates `path` with an admin-only protected DACL, or verifies an existing directory is a real
/// directory owned by SYSTEM/Administrators and resets its DACL to the admin-only one.
fn secure_dir(path: &Path) -> io::Result<()> {
    let sddl: Vec<u16> = ADMIN_ONLY.encode_utf16().chain(Some(0)).collect();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(sddl.as_ptr()), SDDL_REVISION_1, &mut descriptor, None) }?;
    let _descriptor = LocalMemory(descriptor.0);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: descriptor.0, bInheritHandle: BOOL(0),
    };
    let name: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    // Creating with the descriptor is atomic: no window where ProgramData's user-writable ACEs apply.
    if let Err(e) = unsafe { CreateDirectoryW(PCWSTR(name.as_ptr()), Some(&attributes)) } {
        let e = io::Error::from(e);
        if e.raw_os_error() != Some(ERROR_ALREADY_EXISTS.0 as i32) { return Err(e); }
    }
    // Open the entry itself, never a reparse target, and validate through the same handle.
    let dir = fs::OpenOptions::new().access_mode(READ_CONTROL.0 | WRITE_DAC.0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0 | FILE_FLAG_OPEN_REPARSE_POINT.0).open(path)?;
    let meta = dir.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 || !meta.is_dir() { return Err(refused(path)); }
    let handle = HANDLE(dir.as_raw_handle());
    let mut owner = PSID::default();
    let mut owner_descriptor = PSECURITY_DESCRIPTOR::default();
    let status = unsafe { GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, Some(&mut owner), None, None, None,
        Some(&mut owner_descriptor)) };
    let _owner_descriptor = LocalMemory(owner_descriptor.0);
    if status != ERROR_SUCCESS { return Err(io::Error::from_raw_os_error(status.0 as i32)); }
    // A standard user can pre-create folders in ProgramData; such an owner keeps WRITE_DAC forever.
    if owner.0.is_null() || !unsafe { IsWellKnownSid(owner, WinBuiltinAdministratorsSid).as_bool() || IsWellKnownSid(owner, WinLocalSystemSid).as_bool() } {
        return Err(refused(path));
    }
    let mut present = BOOL(0);
    let mut defaulted = BOOL(0);
    let mut dacl: *mut ACL = null_mut();
    unsafe { GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) }?;
    if !present.as_bool() || dacl.is_null() { return Err(io::Error::other("Güvenlik tanımı oluşturulamadı.")); }
    let status = unsafe { SetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
        None, None, Some(dacl.cast_const()), None) };
    if status != ERROR_SUCCESS { return Err(io::Error::from_raw_os_error(status.0 as i32)); }
    Ok(())
}

fn read_limited(path: &Path) -> io::Result<Vec<u8>> {
    plain(path)?;
    // Open the final component itself, so a link swapped in after `plain` is still refused.
    let file = fs::OpenOptions::new().read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0).open(path)?;
    let meta = file.metadata()?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 || !meta.is_file() { return Err(refused(path)); }
    let mut data = Vec::new();
    file.take(MAX_SETTINGS + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_SETTINGS { return Err(io::Error::other("Ayar dosyası çok büyük.")); }
    Ok(data)
}

pub struct Files { pub dir: PathBuf, pub settings: PathBuf, pub logs: PathBuf, recent: VecDeque<String> }

impl Files {
    pub fn new() -> io::Result<Self> {
        let dir = known_folder(&FOLDERID_ProgramData)?.join("SDPI");
        secure_dir(&dir)?;
        let logs = dir.join("logs");
        secure_dir(&logs)?;
        Ok(Self { settings:dir.join("settings.json"), dir, logs, recent:VecDeque::with_capacity(300) })
    }

    /// Validates the admin-only folders and the target file before anything is written there.
    fn check(&self, file: &Path) -> io::Result<()> {
        plain(&self.dir)?;
        plain(&self.logs)?;
        plain(file)
    }

    /// Path for a log file inside the admin-only log folder, refused when it is a reparse point.
    pub fn log_file(&self, name: &str) -> io::Result<PathBuf> {
        let path = self.logs.join(name);
        self.check(&path)?;
        Ok(path)
    }

    /// One-time, read-only import of the pre-2.0 per-user settings file.
    fn migrate(&self) -> Option<Value> {
        let old_dir = known_folder(&FOLDERID_RoamingAppData).ok()?.join("SDPI");
        plain(&old_dir).ok()?;
        let raw: Value = serde_json::from_slice(&read_limited(&old_dir.join("settings.json")).ok()?).ok()?;
        raw.is_object().then(|| normalize(&raw))
    }

    pub fn load(&self) -> (Value, String) {
        match read_limited(&self.settings) {
            Ok(data) => match serde_json::from_slice::<Value>(&data) {
                Ok(raw) if raw.is_object() => (normalize(&raw), String::new()),
                _ => (defaults(), "Ayar dosyası okunamadı. Varsayılan ayarlar kullanılıyor.".into()),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let v = self.migrate().unwrap_or_else(defaults);
                let warning = self.save(&v).err().map(|e| e.to_string()).unwrap_or_default();
                (v, warning)
            }
            Err(e) => (defaults(), e.to_string()),
        }
    }

    pub fn save(&self, settings: &Value) -> io::Result<()> {
        self.check(&self.settings)?;
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let tmp = self.settings.with_extension(format!("{}.{}.tmp",std::process::id(),nonce));
        // create_new never follows an existing link at the temporary name.
        let mut file = fs::OpenOptions::new().create_new(true).write(true).open(&tmp)?;
        let result = (|| {
            serde_json::to_writer_pretty(&mut file, settings)?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            drop(file);
            plain(&self.settings)?;
            fs::rename(&tmp, &self.settings)
        })();
        if result.is_err() { let _ = fs::remove_file(&tmp); }
        result
    }

    pub fn log(&mut self, level: &str, message: &str, settings: &Value) {
        let rank = |v: &str| match v { "DEBUG"=>0,"INFO"=>1,"WARNING"=>2,_=>3 };
        if rank(level) < rank(settings["general"]["log_level"].as_str().unwrap_or("INFO")) { return; }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let line = format!("{now} [{level}] {message}");
        if self.recent.len() == 300 { self.recent.pop_front(); }
        self.recent.push_back(line.clone());
        let Ok(path) = self.log_file("app.log") else { return; };
        if fs::metadata(&path).is_ok_and(|m| m.len() + line.len() as u64 + 1 >= 2*1024*1024) {
            for suffix in (1..=2).rev() {
                let _ = fs::rename(self.logs.join(format!("app.log.{suffix}")),self.logs.join(format!("app.log.{}",suffix+1)));
            }
            let _ = fs::rename(&path,self.logs.join("app.log.1"));
        }
        if plain(&path).is_err() { return; }
        if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(file,"{line}");
        }
    }
}
