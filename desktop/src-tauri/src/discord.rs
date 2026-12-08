use crate::autostart::{system_tool,run_hidden};
use serde_json::{json, Value};
use std::{env, ffi::{OsStr, OsString, c_void}, io, mem::{size_of, zeroed}, os::windows::{
    ffi::{OsStrExt, OsStringExt}, io::{AsRawHandle, FromRawHandle, OwnedHandle}},
    path::{Path, PathBuf}, ptr::{null, null_mut}, time::{Duration, Instant}};
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE, ERROR_NO_MORE_FILES, WAIT_TIMEOUT},
    Security::{DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_ALL_ACCESS, TOKEN_DUPLICATE, TOKEN_QUERY},
    System::{Diagnostics::ToolHelp::*, Threading::*},
    UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId},
};

fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE { Err(io::Error::last_os_error()) }
    else { Ok(unsafe { OwnedHandle::from_raw_handle(handle) }) }
}

const NAMES: &[&str] = &["discord.exe","discordcanary.exe","discordptb.exe","update.exe","updater_launcher.exe",
    "discordsystemhelper.exe","discordhookhelper.exe","discordhookhelper64.exe","audio_effects_helper.exe","gpu_encoder_helper.exe"];

fn normalized(path: &Path) -> Option<PathBuf> {
    let path = path.canonicalize().ok()?;
    Some(PathBuf::from(path.to_string_lossy().to_lowercase()))
}

fn roots(config: &Value) -> Vec<PathBuf> {
    config["process_match"]["install_roots"].as_array().into_iter().flatten().filter_map(Value::as_str)
        .filter_map(|raw| {
            let mut result = OsString::new();
            let mut parts = raw.split('%');
            result.push(parts.next()?);
            while let Some(variable) = parts.next() {
                result.push(env::var_os(variable)?);
                result.push(parts.next()?);
            }
            let path = PathBuf::from(result);
            if path.is_absolute() { normalized(&path) } else { None }
        }).collect()
}

struct Process { handle: OwnedHandle, pid: u32, parent: u32, path: PathBuf, name: String }
fn processes(config: &Value, terminate: bool) -> io::Result<Vec<Process>> {
    let roots = roots(config);
    let mut result = Vec::new();
    if roots.is_empty() { return Ok(result); }
    let snapshot = owned(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS,0) })?;
    let mut entry: PROCESSENTRY32W = unsafe { zeroed() };
    entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
    let mut more = unsafe { Process32FirstW(snapshot.as_raw_handle(),&mut entry) };
    while more != 0 {
        let end = entry.szExeFile.iter().position(|c| *c == 0).unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..end]).to_lowercase();
        if NAMES.contains(&name.as_str()) {
            let rights = PROCESS_QUERY_LIMITED_INFORMATION | if terminate { PROCESS_TERMINATE | 0x00100000 } else { 0 };
            if let Ok(handle) = owned(unsafe { OpenProcess(rights,0,entry.th32ProcessID) }) {
                let mut buf = vec![0;32768];
                let mut n = buf.len() as u32;
                if unsafe { QueryFullProcessImageNameW(handle.as_raw_handle(),0,buf.as_mut_ptr(),&mut n) } != 0 {
                    let path = PathBuf::from(OsString::from_wide(&buf[..n as usize]));
                    // Recheck the opened process image, so PID reuse cannot target another executable.
                    if normalized(&path).is_some_and(|p| p.file_name() == Some(OsStr::new(&name)) && roots.iter().any(|r|p.starts_with(r))) {
                        result.push(Process { handle, pid:entry.th32ProcessID, parent:entry.th32ParentProcessID, path, name });
                    }
                }
            }
        }
        more = unsafe { Process32NextW(snapshot.as_raw_handle(),&mut entry) };
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) { return Err(error); }
    Ok(result)
}

pub fn detect(settings: &Value) -> Result<Vec<Value>,String> {
    let found = processes(settings,false).map_err(|e|e.to_string())?;
    Ok(found.iter().map(|p| {
        let role = if matches!(p.name.as_str(),"update.exe"|"updater_launcher.exe") { "Updater" }
            else if found.iter().any(|other|other.pid == p.parent) { "Child" } else { "Main" };
        json!({"pid":p.pid,"parent_pid":p.parent,"role":role,"exe_path":p.path,"signature_valid":null,"signer_name":"Yerel tespit"})
    }).collect())
}

fn wide(value: &OsStr) -> Vec<u16> { value.encode_wide().chain(Some(0)).collect() }

// Discord's per-user updater must run as the interactive desktop user.
fn launch_as_desktop_user(exe: &Path, root: &Path, variant: Option<&str>) -> io::Result<()> {
    let mut shell_pid = 0;
    unsafe { GetWindowThreadProcessId(GetShellWindow(),&mut shell_pid); }
    let shell = owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION,0,shell_pid) })?;
    let mut token = null_mut();
    if unsafe { OpenProcessToken(shell.as_raw_handle(),TOKEN_DUPLICATE | TOKEN_QUERY,&mut token) } == 0 { return Err(io::Error::last_os_error()); }
    let token = owned(token)?;
    let mut primary = null_mut();
    if unsafe { DuplicateTokenEx(token.as_raw_handle(),TOKEN_ALL_ACCESS,null(),SecurityImpersonation,TokenPrimary,&mut primary) } == 0 { return Err(io::Error::last_os_error()); }
    let primary = owned(primary)?;
    let mut args = OsString::from("\"");
    args.push(exe);
    args.push("\"");
    if let Some(name) = variant { args.push(" --processStart "); args.push(name); }
    let mut start: STARTUPINFOW = unsafe { zeroed() };
    start.cb = size_of::<STARTUPINFOW>() as u32;
    let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
    if unsafe { CreateProcessWithTokenW(primary.as_raw_handle(),0,wide(exe.as_os_str()).as_ptr(),wide(&args).as_mut_ptr(),
        DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP,null(),wide(root.as_os_str()).as_ptr(),&start,&mut info) } == 0 {
        return Err(io::Error::last_os_error());
    }
    drop(owned(info.hThread)?);
    drop(owned(info.hProcess)?);
    Ok(())
}

pub fn launch() -> Result<(),String> {
    let local = env::var_os("LOCALAPPDATA").ok_or("Discord kurulum klasörü bulunamadı.")?;
    for variant in ["Discord","DiscordPTB","DiscordCanary"] {
        let root = Path::new(&local).join(variant);
        let name = format!("{variant}.exe");
        let updater = root.join("Update.exe");
        let (exe,arg) = if updater.is_file() { (updater,Some(name.as_str())) } else { (root.join(&name),None) };
        if exe.is_file() {
            let Err(first) = launch_as_desktop_user(&exe,&root,arg) else { return Ok(()); };
            // Fallback: let the desktop shell open Discord's Start menu shortcut unelevated.
            if let Some(appdata) = env::var_os("APPDATA") {
                let shortcut = Path::new(&appdata).join(r"Microsoft\Windows\Start Menu\Programs\Discord Inc").join(format!("{variant}.lnk"));
                if shortcut.is_file() {
                    if let Some(windir) = env::var_os("SystemRoot") {
                        if std::process::Command::new(Path::new(&windir).join("explorer.exe")).arg(&shortcut).spawn().is_ok() {
                            return Ok(());
                        }
                    }
                }
            }
            return Err(format!("Discord başlatılamadı: {first}"));
        }
    }
    Err("Discord masaüstü uygulaması bulunamadı.".into())
}

#[link(name="ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(process: HANDLE, class: u32, data: *mut c_void, size: u32, returned: *mut u32) -> i32;
}
#[repr(C)]
struct UnicodeString { length:u16, maximum:u16, buffer:*const u16 }

// ProcessCommandLineInformation returns a counted UNICODE_STRING within the caller's buffer.
fn is_network_service(process: &Process) -> bool {
    let mut data = vec![0usize; 0x11000 / size_of::<usize>()];
    let base = data.as_mut_ptr();
    let size = size_of_val(data.as_slice()) as u32;
    let mut used = 0;
    if unsafe { NtQueryInformationProcess(process.handle.as_raw_handle(),60,base.cast(),size,&mut used) } < 0
        || used < size_of::<UnicodeString>() as u32 || used > size { return false; }
    let value = unsafe { &*base.cast::<UnicodeString>() };
    let start = value.buffer as usize;
    if start < base as usize || start % 2 != 0 || value.length % 2 != 0 ||
        start.saturating_add(value.length as usize) > base as usize + used as usize { return false; }
    let chars = unsafe { std::slice::from_raw_parts(value.buffer, value.length as usize / 2) };
    String::from_utf16_lossy(chars).to_ascii_lowercase().contains("network.mojom.networkservice")
}

/// Blocking: waits up to 2.5 s. Every target is attempted; errors are collected, not short-circuited.
fn terminate(settings: &Value, only_network: bool) -> io::Result<()> {
    let found = processes(settings,true)?;
    let targets: Vec<_> = found.iter().filter(|p| !only_network || is_network_service(p)).collect();
    let deadline = Instant::now() + Duration::from_millis(2500);
    for p in &targets {
        unsafe { TerminateProcess(p.handle.as_raw_handle(),1); }
    }
    let mut errors = Vec::new();
    for p in targets {
        let handle = p.handle.as_raw_handle();
        let left = deadline.saturating_duration_since(Instant::now()).as_millis() as u32;
        match unsafe { WaitForSingleObject(handle,left) } {
            0 => {},
            WAIT_TIMEOUT => {
                if unsafe { TerminateProcess(handle,1) } == 0 { errors.push(format!("{} ({}): {}",p.name,p.pid,io::Error::last_os_error())); }
            }
            _ => errors.push(format!("{} ({}): {}",p.name,p.pid,io::Error::last_os_error())),
        }
    }
    if errors.is_empty() { Ok(()) } else { Err(io::Error::other(errors.join("; "))) }
}

pub fn close(settings: &Value) -> Result<(),String> { terminate(settings,false).map_err(|e|e.to_string()) }

pub fn repair(settings: &Value) -> Result<(),String> {
    let flushed = system_tool("ipconfig.exe").and_then(|mut cmd|run_hidden(cmd.arg("/flushdns"),Duration::from_secs(3)));
    terminate(settings,true).map_err(|e|format!("Discord ağ hizmeti yenilenemedi: {e}"))?;
    flushed.map_err(|e|format!("DNS önbelleği temizlenemedi: {e}"))
}
