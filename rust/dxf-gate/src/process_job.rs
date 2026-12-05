//! OS-level process-tree isolation and orphan-descendant reaping (FIX-DEF-A04).
//!
//! On Windows: creates a Win32 Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`,
//! assigns the spawned child to the Job Object, redirects stdout/stderr to temp files
//! (preventing pipe deadlocks), and closes the Job handle on BOTH normal exit AND
//! timeout so the Windows kernel terminates all orphan grandchildren immediately.

use std::fs::{self, File};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct RunOutput {
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub timed_out: bool,
}

fn make_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    let base = std::env::temp_dir();
    let pid = std::process::id();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = base.join(format!("{}_{}_{}", prefix, pid, nanos));
    fs::create_dir_all(&dir).map_err(|e| format!("Failed to create temp dir: {}", e))?;
    Ok(dir)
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

    let (exit_code, timed_out) = {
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
        let mut exit_code: Option<i32> = None;

        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    exit_code = status.code();
                    break;
                }
                Ok(None) => {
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
        (exit_code, timed_out)
    };

    // Brief yield on Windows so kernel releases redirected file handles from reaped grandchildren
    std::thread::sleep(Duration::from_millis(30));
    let stdout = fs::read(&out_path).unwrap_or_default();
    let stderr = fs::read(&err_path).unwrap_or_default();
    let _ = fs::remove_dir_all(&tmp_dir);

    Ok(RunOutput {
        exit_code: if timed_out { None } else { exit_code },
        stdout,
        stderr,
        timed_out,
    })
}
