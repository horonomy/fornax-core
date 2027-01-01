//! FORNX-538: the opencode bridge must not open its daemon connection before
//! it has something to send. An eager connect that stays idle is handed off by
//! the daemon as an unidentified connection and downgrades every session's
//! verdicts on the host (see `HandoffGuard` in `fornax-daemon`).

use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::time::Duration;

#[test]
fn bridge_does_not_connect_before_it_has_a_line_to_forward() {
    // A short path: `sockaddr_un` is limited to ~104 bytes on macOS.
    let home = std::path::PathBuf::from(format!("/tmp/fx-lc-{}", &uuid_suffix()));
    std::fs::create_dir_all(&home).unwrap();
    let sock = home.join("fornax.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    listener.set_nonblocking(true).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_fornax-hook-opencode"))
        .env("FORNAX_HOME", &home)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn fornax-hook-opencode");

    // stdin stays open and silent: a bridge that connected eagerly would have
    // done so by now.
    std::thread::sleep(Duration::from_millis(700));
    match listener.accept() {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        Ok(_) => panic!("the bridge connected to the daemon before it had anything to send"),
        Err(e) => panic!("unexpected accept error: {e}"),
    }

    // Closing stdin ends the bridge without it ever having connected.
    drop(child.stdin.take());
    let status = child.wait().unwrap();
    assert!(status.success(), "bridge exited abnormally: {status:?}");
    assert!(
        matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "no connection is made on a clean idle shutdown either"
    );

    std::fs::remove_dir_all(&home).ok();
}

fn uuid_suffix() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    format!("{:08x}{:x}", nanos, std::process::id())
}
