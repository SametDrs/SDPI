use serde_json::Value;
use std::{io, os::windows::io::AsRawHandle, time::Duration};
use tokio::{net::windows::named_pipe::{ClientOptions, NamedPipeClient}, sync::Mutex, time::timeout};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;

pub struct Pipe {
    path: String,
    pid: u32,
    connection: Mutex<Option<NamedPipeClient>>,
}

impl Pipe {
    pub fn new(pid: u32) -> Self {
        Self { path: format!(r"\\.\pipe\SDPI.Engine.{}", std::process::id()), pid, connection: Mutex::new(None) }
    }

    fn open(&self) -> io::Result<NamedPipeClient> {
        // SECURITY_IDENTIFICATION prevents a local pipe imposter impersonating the elevated client.
        const IDENTIFICATION_ONLY: u32 = 0x0010_0000 | 0x0001_0000;
        let client = ClientOptions::new().security_qos_flags(IDENTIFICATION_ONLY).open(&self.path)?;
        let mut pid = 0;
        if unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if pid != self.pid { return Err(io::Error::other("Motor kanalının sahibi doğrulanamadı.")); }
        Ok(client)
    }

    pub async fn request(&self, payload: Value) -> Result<Value,String> {
        let mut bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        if bytes.len() > 8192 { return Err("Motor isteği çok büyük.".into()); }
        let mut slot = self.connection.lock().await;
        let mut error = String::new();
        for attempt in 0..2 {
            if attempt != 0 { tokio::time::sleep(Duration::from_millis(60)).await; }
            // Taking ownership ensures cancellation cannot leave a partial reply in the cache.
            let client = match slot.take().map_or_else(|| self.open(), Ok) {
                Ok(client) => client,
                Err(e) => { error = e.to_string(); continue; }
            };
            match timeout(Duration::from_secs(2), exchange(&client,&bytes)).await {
                Ok(Ok(reply)) => {
                    if reply["ok"] != true { return Err(reply["error"].as_str().unwrap_or("Motor isteği reddedildi.").to_owned()); }
                    if reply["cmd"] != payload["cmd"] { return Err("Beklenmeyen motor yanıtı.".into()); }
                    if reply["cmd"] == "get_status" && !reply["stats"].is_object() {
                        return Err("Motor istatistikleri okunamadı.".into());
                    }
                    *slot = Some(client);
                    return Ok(reply);
                }
                Ok(Err(e)) => error = e.to_string(),
                Err(_) => error = "Motor yanıtı zaman aşımına uğradı.".into(),
            }
        }
        Err(error)
    }
}

async fn exchange(pipe: &NamedPipeClient, mut request: &[u8]) -> io::Result<Value> {
    while !request.is_empty() {
        pipe.writable().await?;
        match pipe.try_write(request) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => request = &request[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        }
    }
    let mut line = Vec::new();
    let mut chunk = [0;4096];
    loop {
        pipe.readable().await?;
        let n = match pipe.try_read(&mut chunk) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        };
        if line.len() + n > 131072 { return Err(io::Error::other("Motor yanıtı çok büyük.")); }
        line.extend_from_slice(&chunk[..n]);
        if chunk[..n].contains(&b'\n') {
            return serde_json::from_slice(&line).map_err(io::Error::other);
        }
    }
}
