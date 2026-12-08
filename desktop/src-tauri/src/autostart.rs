use std::{ffi::OsString, fs, io::{self, Write}, os::windows::{ffi::OsStringExt, process::CommandExt}, path::{Path,PathBuf},
    process::{Command,Stdio}, thread, time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree},
    Security::{Authorization::ConvertSidToStringSidW, GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER},
    System::{SystemInformation::GetSystemDirectoryW, Threading::{GetCurrentProcess, OpenProcessToken}},
};

pub const HIDDEN: u32 = 0x08000000;
const TASK: &str = "SDPI_AutoStart";

pub fn system_dir() -> io::Result<PathBuf> {
    let mut buf = [0u16; 32768];
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() { return Err(io::Error::last_os_error()); }
    Ok(OsString::from_wide(&buf[..len]).into())
}

pub fn system_tool(name: &str) -> io::Result<Command> {
    let directory = system_dir()?;
    let mut command = Command::new(directory.join(name));
    command.current_dir(directory);
    command.creation_flags(HIDDEN);
    Ok(command)
}

pub fn run_hidden(command: &mut Command, limit: Duration) -> io::Result<()> {
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn()?;
    let deadline = Instant::now() + limit;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => return Ok(()),
            Ok(Some(status)) => return Err(io::Error::other(status.to_string())),
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            result => {
                let error = result.err().unwrap_or_else(||io::ErrorKind::TimedOut.into());
                if child.kill().is_ok() { let _ = child.wait(); }
                return Err(error);
            }
        }
    }
}

fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '&' => out.push_str("&amp;"), '<' => out.push_str("&lt;"), '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"), '\'' => out.push_str("&apos;"), _ => out.push(c),
        }
    }
    out
}

fn task_xml(sid: &str, exe: &str) -> String {
    let sid = xml_escape(sid);
    let command = xml_escape(&format!("\"{exe}\""));
    format!(r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>SDPI</Description></RegistrationInfo>
  <Triggers>
    <LogonTrigger><Enabled>true</Enabled><UserId>{sid}</UserId></LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>{sid}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>{command}</Command><Arguments>--minimized</Arguments></Exec>
  </Actions>
</Task>
"#)
}

/// Removes the temporary task definition on every exit path.
struct TempFile(PathBuf);
impl Drop for TempFile {
    fn drop(&mut self) { let _ = fs::remove_file(&self.0); }
}

/// Blocking: waits for schtasks.exe. `dir` must be the admin-only ProgramData folder.
pub fn configure(enabled: bool, dir: &Path) -> Result<(),String> {
    let run = || -> io::Result<()> {
        let mut cmd = system_tool("schtasks.exe")?;
        if enabled {
            let exe = std::env::current_exe()?;
            let exe = exe.to_str().ok_or_else(|| io::Error::other("Uygulama yolu okunamadı."))?;
            let sid = current_sid().ok_or_else(|| io::Error::other("Kullanıcı kimliği okunamadı."))?;
            crate::settings::plain(dir)?;
            let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
            let path = dir.join(format!("autostart.{}.{nonce}.xml",std::process::id()));
            // create_new refuses an existing entry (including links) at the temporary name.
            let mut file = fs::OpenOptions::new().create_new(true).write(true).open(&path)?;
            let temp = TempFile(path);
            let mut bytes = vec![0xFF,0xFE];
            bytes.extend(task_xml(&sid,exe).encode_utf16().flat_map(u16::to_le_bytes));
            file.write_all(&bytes)?;
            file.sync_all()?;
            drop(file);
            cmd.args(["/Create","/TN",TASK,"/XML"]).arg(&temp.0).arg("/F");
            return run_hidden(&mut cmd,Duration::from_secs(8));
        }
        if !system_dir()?.join("Tasks").join(TASK).try_exists()? { return Ok(()); }
        cmd.args(["/Delete","/TN",TASK,"/F"]);
        run_hidden(&mut cmd,Duration::from_secs(8))
    };
    run().map_err(|e| format!("Görev Zamanlayıcı işlemi başarısız: {e}"))
}

pub fn current_sid() -> Option<String> {
    let mut token = std::ptr::null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut token) } == 0 { return None; }
    let mut bytes = 0;
    unsafe { GetTokenInformation(token,TokenUser,std::ptr::null_mut(),0,&mut bytes); }
    let mut storage = vec![0usize;(bytes as usize).div_ceil(size_of::<usize>())];
    let ok = unsafe { GetTokenInformation(token,TokenUser,storage.as_mut_ptr().cast(),bytes,&mut bytes) };
    unsafe { CloseHandle(token); }
    if ok == 0 || (bytes as usize) < size_of::<TOKEN_USER>() { return None; }
    let user = unsafe { &*storage.as_ptr().cast::<TOKEN_USER>() };
    let mut raw = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid,&mut raw) } == 0 { return None; }
    // ConvertSidToStringSidW returns a LocalAlloc-owned, null-terminated string.
    let mut len = 0;
    while unsafe { *raw.add(len) } != 0 { len += 1; }
    let result = String::from_utf16(unsafe { std::slice::from_raw_parts(raw,len) }).ok();
    unsafe { LocalFree(raw.cast()); }
    result
}
