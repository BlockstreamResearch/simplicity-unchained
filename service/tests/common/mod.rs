//! Helpers for tests that run the real service binary.
#![allow(dead_code)]

use std::{
    io::{Read, Write},
    net::SocketAddr,
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use tempfile::{NamedTempFile, TempDir};

pub struct ServiceProcess(pub Child);

impl ServiceProcess {
    pub fn spawn(directory: &Path, config: Option<&Path>) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_service"));
        command.arg("start").current_dir(directory);
        if let Some(config) = config {
            command.arg("--config").arg(config);
        }
        Self(
            command
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        )
    }

    pub fn assert_failure(&mut self, expected: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(
                    !status.success(),
                    "startup unexpectedly exited successfully"
                );
                let mut logs = String::new();
                self.0
                    .stdout
                    .take()
                    .unwrap()
                    .read_to_string(&mut logs)
                    .unwrap();
                self.0
                    .stderr
                    .take()
                    .unwrap()
                    .read_to_string(&mut logs)
                    .unwrap();
                assert!(logs.contains(expected), "missing startup error: {expected}");
                return logs;
            }
            assert!(Instant::now() < deadline, "startup did not fail promptly");
            thread::sleep(Duration::from_millis(10));
        }
    }

    /// Sends SIGTERM, requires a clean exit within `limit` and returns the service's log.
    pub fn stop(&mut self, limit: Duration) -> String {
        // SAFETY: the child has not been waited for, so its process ID is still valid.
        assert_eq!(unsafe { libc::kill(self.0.id() as i32, libc::SIGTERM) }, 0);
        let deadline = Instant::now() + limit;
        let status = loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < deadline, "service did not stop in time");
            thread::sleep(Duration::from_millis(10));
        };
        assert!(status.success(), "{status}");
        let mut log = String::new();
        let stdout = self.0.stdout.as_mut().unwrap();
        stdout.read_to_string(&mut log).unwrap();
        log
    }

    /// Waits until a service configured with port 0 listens, and returns its address.
    ///
    /// Reserving a port in the test and releasing it for the service would be a race: a
    /// process that another test is starting can briefly inherit the reserved listener.
    pub fn wait_until_listening(&mut self) -> SocketAddr {
        let stdout = self.0.stdout.as_mut().unwrap();
        let mut log = Vec::new();
        let mut byte = [0];
        // Unbuffered, so that the rest of the log stays available to `stop`.
        while stdout.read(&mut byte).unwrap() == 1 {
            log.push(byte[0]);
            if byte[0] != b'\n' {
                continue;
            }
            let text = String::from_utf8_lossy(&log);
            if let Some((_, address)) = text.split_once("Starting service on 0.0.0.0:") {
                let port = address.split_once("...").unwrap().0.parse().unwrap();
                return SocketAddr::from(([127, 0, 0, 1], port));
            }
        }
        panic!("service exited during startup");
    }
}

impl Drop for ServiceProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn configuration(key: &str, port: u16) -> String {
    format!(
        "[service]\nport = {port}\nprivate_key = \"{key}\"\n\
         bitcoin_network = \"testnet4\"\n"
    )
}

pub fn write_configuration(directory: &Path, contents: &str) -> NamedTempFile {
    let mut file = NamedTempFile::new_in(directory).unwrap();
    file.write_all(contents.as_bytes()).unwrap();
    file
}

pub fn test_directory() -> TempDir {
    TempDir::new_in(std::env::current_dir().unwrap()).unwrap()
}
