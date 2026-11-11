//! Who is at the other end of the service's pipe, from the client's own token (WP-333).
//!
//! The service impersonates the client (`ImpersonateNamedPipeClient`) and reads the
//! token of its own thread (`OpenThreadToken`), so it's the account that actually
//! opened the pipe, not a process found by its ID, which could have exited and been
//! replaced.

use super::ipc_guard::{Caller, Level};
use hbb_common::log;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    GetLengthSid, GetTokenInformation, IsValidSid, RevertToSelf, TokenElevation,
    TokenElevationType, TokenElevationTypeLimited, TokenUser, TOKEN_ELEVATION,
    TOKEN_ELEVATION_TYPE, TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
};

/// S-1-5-18, LocalSystem, as bytes.
const SYSTEM_SID: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];

struct Token(HANDLE);

impl Drop for Token {
    fn drop(&mut self) {
        // SAFETY: a handle this module opened, closed once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// The caller on a pipe the client has already written to (Windows refuses to
/// impersonate before that). Unknown when it can't be told.
pub fn pipe_caller(pipe: isize) -> Caller {
    let Some(token) = client_token(HANDLE(pipe as *mut core::ffi::c_void)) else {
        log::warn!("ipc: couldn't identify a caller");
        return Caller::unknown();
    };
    let Some(sid) = token_sid(&token) else {
        return Caller::unknown();
    };
    let own = own_token().and_then(|t| token_sid(&t));
    let elevated = token_info::<TOKEN_ELEVATION>(&token, TokenElevation)
        .map_or(false, |e| e.TokenIsElevated != 0);
    // An administrator whose token UAC filtered.
    let filtered_admin = token_info::<TOKEN_ELEVATION_TYPE>(&token, TokenElevationType)
        .map_or(false, |t| t == TokenElevationTypeLimited);
    let level = if sid == SYSTEM_SID || own.as_deref() == Some(&sid[..]) {
        Level::Service
    } else if elevated || filtered_admin {
        Level::Admin
    } else {
        Level::User
    };
    Caller {
        level,
        id: sid.iter().map(|b| format!("{b:02x}")).collect(),
    }
}

/// The client's token: impersonate it on this thread, open the thread's token, and
/// stop impersonating before anything else runs on this thread.
fn client_token(pipe: HANDLE) -> Option<Token> {
    // SAFETY: plain Win32 calls on a live pipe handle; nothing is awaited between
    // impersonating and reverting.
    unsafe {
        ImpersonateNamedPipeClient(pipe).ok()?;
        let mut handle = HANDLE::default();
        // OpenAsSelf: the service's own rights open the token, not the client's.
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut handle);
        if RevertToSelf().is_err() {
            // Carrying on as the client would run the service with its rights.
            log::error!("ipc: couldn't stop impersonating a caller, exiting");
            std::process::abort();
        }
        opened.ok()?;
        Some(Token(handle))
    }
}

fn own_token() -> Option<Token> {
    let mut handle = HANDLE::default();
    // SAFETY: the current process's pseudo-handle and a fresh out-handle.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle).ok()? };
    Some(Token(handle))
}

/// A fixed-size token information class.
fn token_info<T: Copy>(token: &Token, class: TOKEN_INFORMATION_CLASS) -> Option<T> {
    let mut value = std::mem::MaybeUninit::<T>::zeroed();
    let mut len = 0u32;
    // SAFETY: the buffer is exactly a T, its size is passed.
    unsafe {
        GetTokenInformation(
            token.0,
            class,
            Some(value.as_mut_ptr() as *mut _),
            std::mem::size_of::<T>() as u32,
            &mut len,
        )
        .ok()?;
        Some(value.assume_init())
    }
}

/// The token's user SID, as bytes.
fn token_sid(token: &Token) -> Option<Vec<u8>> {
    let mut size = 0u32;
    // SAFETY: the first call only asks for the size; the buffer is u64s so the
    // TOKEN_USER read from it is aligned, and the SID it points to lies in it.
    unsafe {
        let _ = GetTokenInformation(token.0, TokenUser, None, 0, &mut size);
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        GetTokenInformation(
            token.0,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut _),
            size,
            &mut size,
        )
        .ok()?;
        let sid = (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid;
        if sid.is_invalid() || !IsValidSid(sid).as_bool() {
            return None;
        }
        Some(std::slice::from_raw_parts(sid.0 as *const u8, GetLengthSid(sid) as usize).to_vec())
    }
}
