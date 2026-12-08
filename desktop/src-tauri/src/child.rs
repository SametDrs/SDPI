use std::{ffi::{OsStr,OsString}, io, mem::{size_of,zeroed}, os::windows::{ffi::OsStrExt,io::{AsRawHandle,FromRawHandle,OwnedHandle}},
    path::Path, process::Command, ptr::{null,null_mut}};
use windows_sys::Win32::{Foundation::{WAIT_OBJECT_0,WAIT_TIMEOUT},
    System::{JobObjects::*, Threading::*}};

pub struct Child {
    process: OwnedHandle,
    // The only job handle lives in the host. Windows closes it even after a hard crash.
    _job: OwnedHandle,
    pub pid: u32,
}

struct Attributes(Vec<usize>);
impl Drop for Attributes {
    fn drop(&mut self) { unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()); } }
}

fn wide(s: &OsStr) -> Vec<u16> { s.encode_wide().chain(Some(0)).collect() }

impl Child {
    pub fn spawn(command: &Command, directory: &Path) -> io::Result<Self> {
        let job = unsafe { CreateJobObjectW(null(),null()) };
        if job.is_null() { return Err(io::Error::last_os_error()); }
        let job = unsafe { OwnedHandle::from_raw_handle(job) };
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe { SetInformationJobObject(job.as_raw_handle(),JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),size_of_val(&limits) as u32) } == 0 {
            return Err(io::Error::last_os_error());
        }

        // Attach the job during CreateProcessW, closing the spawn/assign crash window.
        let mut bytes = 0;
        unsafe { InitializeProcThreadAttributeList(null_mut(),1,0,&mut bytes); }
        if bytes == 0 { return Err(io::Error::last_os_error()); }
        let mut storage = vec![0usize;bytes.div_ceil(size_of::<usize>())];
        if unsafe { InitializeProcThreadAttributeList(storage.as_mut_ptr().cast(),1,0,&mut bytes) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut attributes = Attributes(storage);
        let list = attributes.0.as_mut_ptr().cast();
        let handle = job.as_raw_handle();
        if unsafe { UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
            (&handle as *const _ as *const std::ffi::c_void).cast_mut(),size_of_val(&handle),null_mut(),null_mut()) } == 0 {
            return Err(io::Error::last_os_error());
        }

        let mut line = OsString::new();
        for arg in std::iter::once(command.get_program()).chain(command.get_args()) {
            // Our arguments are fixed flags, validated enum values and filenames. Quote every argument
            // and reject values that could change a quoted Windows command-line boundary.
            if arg.encode_wide().any(|c| c == 0 || c == 34) || arg.encode_wide().last() == Some(92) {
                return Err(io::Error::new(io::ErrorKind::InvalidInput,"Geçersiz motor parametresi."));
            }
            if !line.is_empty() { line.push(" "); }
            line.push("\"");
            line.push(arg);
            line.push("\"");
        }
        let mut startup: STARTUPINFOEXW = unsafe { zeroed() };
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.lpAttributeList = list;
        let mut info: PROCESS_INFORMATION = unsafe { zeroed() };
        if unsafe { CreateProcessW(wide(command.get_program()).as_ptr(),wide(&line).as_mut_ptr(),
            null(),null(),0,CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT,null(),wide(directory.as_os_str()).as_ptr(),
            &startup.StartupInfo,&mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        drop(unsafe { OwnedHandle::from_raw_handle(info.hThread) });
        Ok(Self { process:unsafe { OwnedHandle::from_raw_handle(info.hProcess) },_job:job,pid:info.dwProcessId })
    }

    pub fn exit_code(&self) -> io::Result<Option<u32>> {
        match unsafe { WaitForSingleObject(self.process.as_raw_handle(),0) } {
            WAIT_OBJECT_0 => {
                let mut code = 0;
                if unsafe { GetExitCodeProcess(self.process.as_raw_handle(),&mut code) } == 0 { return Err(io::Error::last_os_error()); }
                Ok(Some(code))
            }
            WAIT_TIMEOUT => Ok(None),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub fn kill(&self) -> io::Result<()> {
        if self.exit_code()?.is_some() { return Ok(()); }
        if unsafe { TerminateProcess(self.process.as_raw_handle(),1) } == 0 {
            let error = io::Error::last_os_error();
            if self.exit_code()?.is_none() { return Err(error); }
        }
        match unsafe { WaitForSingleObject(self.process.as_raw_handle(),1500) } {
            WAIT_OBJECT_0 => Ok(()),
            WAIT_TIMEOUT => Err(io::ErrorKind::TimedOut.into()),
            _ => Err(io::Error::last_os_error()),
        }
    }
}
