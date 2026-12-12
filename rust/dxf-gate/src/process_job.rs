//! OS-level process-tree isolation and orphan-descendant reaping (FIX-DEF-A04).
//!
//! On Windows: creates a Win32 Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`,
//! assigns the spawned child to the Job Object, redirects stdout/stderr to temp files
//! (preventing pipe deadlocks), and closes the Job handle on BOTH normal exit AND
//! timeout so the Windows kernel terminates all orphan grandchildren immediately.

use crate::pathguard::MAX_CHILD_OUTPUT_BYTES;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct RunOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
    /// Child output exceeded `MAX_CHILD_OUTPUT_BYTES`; the child was stopped and the capture is a prefix.
    pub output_truncated: bool,
}

fn file_len(p: &Path) -> u64 {
    fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

/// Read at most `MAX_CHILD_OUTPUT_BYTES` from the start of a capture file.
fn read_head(p: &Path) -> Vec<u8> {
    let mut buf = Vec::new();
    if let Ok(f) = File::open(p) {
        let _ = f.take(MAX_CHILD_OUTPUT_BYTES).read_to_end(&mut buf);
    }
    buf
}

fn make_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    // Exclusive creation (fails if the name exists, e.g. a pre-planted link) with a bounded retry.
    for attempt in 0..16u32 {
        let dir = base.join(format!("{}_{}_{}_{}", prefix, pid, nanos, attempt));
        match fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("Failed to create temp dir: {}", e)),
        }
    }
    Err("Failed to create temp dir: name collisions".to_string())
}

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    pub struct JobGuard(HANDLE);

    impl JobGuard {
        // SAFETY: plain Win32 calls; every pointer is null or points to a live local, and the job handle is closed on the failure path or owned by `JobGuard`.
        #[allow(unsafe_code)]
        pub fn new() -> Result<Self, String> {
            unsafe {
                let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if job.is_null() {
                    return Err("CreateJobObjectW failed".to_string());
                }
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const c_void,
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if ok == 0 {
                    CloseHandle(job);
                    return Err("SetInformationJobObject failed".to_string());
                }
                Ok(Self(job))
            }
        }

        // SAFETY: `self.0` is a valid job handle owned by this guard; the child handle is valid while `child` is borrowed.
        #[allow(unsafe_code)]
        pub fn assign(&self, child: &Child) -> Result<(), String> {
            unsafe {
                let h_proc = child.as_raw_handle() as HANDLE;
                let ok = AssignProcessToJobObject(self.0, h_proc);
                if ok == 0 {
                    return Err("AssignProcessToJobObject failed".to_string());
                }
                Ok(())
            }
        }
    }

    impl Drop for JobGuard {
        // SAFETY: closes the handle owned by this guard exactly once, and only if it is non-null.
        #[allow(unsafe_code)]
        fn drop(&mut self) {
            unsafe {
                if !self.0.is_null() {
                    // Closes Job handle -> Windows kernel immediately terminates entire process tree!
                    CloseHandle(self.0);
                }
            }
        }
    }
}

pub fn run_subprocess_isolated(cmd: &[String], timeout_sec: u64) -> Result<RunOutput, String> {
    if cmd.is_empty() {
        return Err("Empty command".to_string());
    }
    let tmp_dir = make_temp_dir("yr_rs_io")?;
    let out_path = tmp_dir.join("stdout.bin");
    let err_path = tmp_dir.join("stderr.bin");

    let out_file = File::create(&out_path).map_err(|e| format!("Create stdout file: {}", e))?;
    let err_file = File::create(&err_path).map_err(|e| format!("Create stderr file: {}", e))?;

    let mut command = Command::new(&cmd[0]);
    command
        .args(&cmd[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_file))
        .stderr(Stdio::from(err_file));

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }

    let (exit_code, timed_out, truncated) = {
        #[cfg(windows)]
        let job = win_job::JobGuard::new()?;

        let mut child = command
            .spawn()
            .map_err(|e| format!("Spawn failed ({}): {}", cmd[0], e))?;

        #[cfg(windows)]
        {
            if let Err(e) = job.assign(&child) {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err(e);
            }
        }

        let deadline = Instant::now() + Duration::from_secs(timeout_sec);
        let mut timed_out = false;
        let mut truncated = false;
        let mut exit_code: Option<i32> = None;

        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    exit_code = status.code();
                    break;
                }
                Ok(None) => {
                    if file_len(&out_path) > MAX_CHILD_OUTPUT_BYTES
                        || file_len(&err_path) > MAX_CHILD_OUTPUT_BYTES
                    {
                        truncated = true;
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    if Instant::now() >= deadline {
                        timed_out = true;
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = fs::remove_dir_all(&tmp_dir);
                    return Err(format!("try_wait error: {}", e));
                }
            }
        }
        // Dropping `job` here immediately reaps ALL orphan grandchildren on BOTH normal exit AND timeout!
        (exit_code, timed_out, truncated)
    };

    // Brief yield on Windows so kernel releases redirected file handles from reaped grandchildren
    std::thread::sleep(Duration::from_millis(30));
    let truncated = truncated
        || file_len(&out_path) > MAX_CHILD_OUTPUT_BYTES
        || file_len(&err_path) > MAX_CHILD_OUTPUT_BYTES;
    let stdout = read_head(&out_path);
    let stderr = read_head(&err_path);
    let _ = fs::remove_dir_all(&tmp_dir);

    Ok(RunOutput {
        exit_code: if timed_out || truncated { None } else { exit_code },
        stdout,
        stderr,
        timed_out,
        output_truncated: truncated,
    })
}
