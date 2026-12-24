//! FORNX-262: a daemon whose UDS ingest listener cannot start must exit
//! non-zero, not keep serving HTTP with ingest permanently dead.
//!
//! Found by the soak investigation: a `$FORNAX_HOME` whose `fornax.sock` path
//! exceeds `SUN_LEN` made `run_uds_server` fail at bind; the daemon logged
//! "UDS server exited" and carried on, so every hook event after that was lost
//! with no sign beyond one log line.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn a_daemon_that_cannot_bind_its_ingest_socket_exits_nonzero() {
    // `sockaddr_un.sun_path` is 104 bytes on macOS and 108 on Linux: go past both.
    let mut home = std::env::temp_dir().join(format!("fnx-uds-exit-{}", std::process::id()));
    while home.join("fornax.sock").as_os_str().len() < 140 {
        home = home.join("long-directory-name-to-pass-sun-len");
    }
    std::fs::create_dir_all(&home).expect("create long home");

    let mut child = Command::new(env!("CARGO_BIN_EXE_fornax-daemon"))
        .env("FORNAX_HOME", &home)
        .env("FORNAX_HTTP_PORT", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn fornax-daemon");

    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll daemon") {
            break Some(status);
        }
        if Instant::now() >= deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    if status.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let top = home
        .ancestors()
        .find(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("fnx-uds-exit-"))
        })
        .map(|p| p.to_path_buf());
    if let Some(top) = top {
        let _ = std::fs::remove_dir_all(top);
    }

    let status = status.expect("daemon kept running with its ingest listener dead");
    assert!(
        !status.success(),
        "a daemon without an ingest listener must exit non-zero, got {status:?}"
    );
}
