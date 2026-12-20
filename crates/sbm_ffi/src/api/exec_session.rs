//! The session a command runs in over SSH (sbm_parser::exec_session): the
//! wrapper that prints it, the reader that finds it on stderr, the check that
//! it is this run's and the command that kills what is left in it.

use flutter_rust_bridge::frb;
use sbm_parser::exec_session as es;
pub use sbm_parser::exec_session::SessionMarker;
pub use sbm_parser::sudo::SudoEntry;

#[frb(mirror(SessionMarker))]
pub struct _SessionMarker {
    pub start: u32,
    pub end: u32,
    pub id: u32,
}

/// How a command reaches root (mirrors sbm_parser::sudo::SudoEntry).
#[frb(mirror(SudoEntry))]
pub enum _SudoEntry {
    /// As this account
    Direct,
    /// `sudo -n`
    SudoNoPassword,
    /// `sudo -S -p ''`, the password first on stdin
    SudoPassword,
}

/// [body], a command line, run the way [entry] says.
#[frb(sync)]
pub fn sudo_entry(entry: SudoEntry, body: String) -> String {
    entry.wrap(&body)
}

#[frb(sync)]
pub fn exec_session_env_name() -> String {
    es::ENV_NAME.to_owned()
}

#[frb(sync)]
pub fn exec_session_owned() -> String {
    es::OWNED.to_owned()
}

#[frb(sync)]
pub fn exec_session_gone() -> String {
    es::GONE.to_owned()
}

#[frb(sync)]
pub fn exec_session_wrap(command: String, nonce: String) -> String {
    es::try_wrap(&command, &nonce).unwrap_or_else(|| {
        log::warn!("exec_session_wrap rejected invalid nonce");
        "false".to_owned()
    })
}

#[frb(sync)]
pub fn exec_session_kill_command(id: u32, entry: SudoEntry) -> String {
    es::try_kill_command(id, entry).unwrap_or_else(|| {
        log::warn!("exec_session_kill_command rejected session id 0");
        "false".to_owned()
    })
}

#[frb(sync)]
pub fn exec_session_owns_command(id: u32, nonce: String) -> String {
    es::try_owns_command(id, &nonce).unwrap_or_else(|| {
        log::warn!("exec_session_owns_command rejected invalid session id or nonce");
        "false".to_owned()
    })
}

/// Where the marker is in what stderr has said so far, or `None` until it is
/// whole.
#[frb(sync)]
pub fn exec_session_find_marker(head: Vec<u8>) -> Option<SessionMarker> {
    es::find_marker(&head)
}

/// How much of what came before a chunk a marker split across chunks can
/// still need: search each chunk with this much in front of it.
#[frb(sync)]
pub fn exec_session_marker_max() -> u32 {
    es::MARKER_MAX
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_wrappers_never_panic_on_zero_id_or_invalid_nonce() {
        assert_eq!(exec_session_wrap("echo ok".into(), "not-hex".into()), "false");
        assert_eq!(exec_session_kill_command(0, SudoEntry::Direct), "false");
        assert_eq!(exec_session_owns_command(0, "0abc".into()), "false");
        assert_eq!(exec_session_owns_command(1, "not-hex".into()), "false");
    }
}
