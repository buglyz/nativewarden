//! Where a sandboxed copy of NativeWarden keeps its files on macOS.
//!
//! A Mac App Store build runs in the App Sandbox, the app and the `nw` inside it alike, and can
//! only share files and sockets through its app group container,
//! `~/Library/Group Containers/<group>`. Both carry the group in their code signature, so each
//! finds the container from its own entitlements; nothing about the group is built in.
//!
//! A sandboxed build signed without a team, as for trying an App Store build locally, has no app
//! group; it keeps its files in its own container instead, where only the app can reach them.

use std::{
    ffi::{CStr, c_char, c_void},
    path::PathBuf,
    ptr,
};

/// Where a sandboxed process keeps its files: its app group container, or without an app group
/// its own container's application support folder. `None` for a process that is not sandboxed,
/// which is every copy outside the Mac App Store.
pub(crate) fn sandbox_dir() -> Option<PathBuf> {
    let mine = Entitlements::of_this_process()?;
    if !mine.is_on("com.apple.security.app-sandbox") {
        return None;
    }
    match mine.first_text("com.apple.security.application-groups") {
        Some(group) => Some(
            nw_core::home_dir()?
                .join("Library/Group Containers")
                .join(group),
        ),
        // Inside the sandbox, `HOME` is the process's own container.
        None => std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map(|home| PathBuf::from(home).join("Library/Application Support/nativewarden")),
    }
}

/// Whether this process runs in the App Sandbox.
pub(crate) fn is_sandboxed() -> bool {
    Entitlements::of_this_process().is_some_and(|mine| mine.is_on("com.apple.security.app-sandbox"))
}

type CFTypeRef = *const c_void;
type CFStringRef = *const c_void;

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(value: CFTypeRef);
    fn CFGetTypeID(value: CFTypeRef) -> usize;
    fn CFBooleanGetTypeID() -> usize;
    fn CFBooleanGetValue(value: CFTypeRef) -> u8;
    fn CFArrayGetTypeID() -> usize;
    fn CFArrayGetCount(array: CFTypeRef) -> isize;
    fn CFArrayGetValueAtIndex(array: CFTypeRef, index: isize) -> CFTypeRef;
    fn CFStringGetTypeID() -> usize;
    fn CFStringCreateWithBytes(
        allocator: CFTypeRef,
        bytes: *const u8,
        length: isize,
        encoding: u32,
        is_external: u8,
    ) -> CFStringRef;
    fn CFStringGetCString(
        string: CFStringRef,
        buffer: *mut c_char,
        size: isize,
        encoding: u32,
    ) -> u8;
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecTaskCreateFromSelf(allocator: CFTypeRef) -> CFTypeRef;
    fn SecTaskCopyValueForEntitlement(
        task: CFTypeRef,
        entitlement: CFStringRef,
        error: *mut CFTypeRef,
    ) -> CFTypeRef;
}

const UTF8: u32 = 0x0800_0100;

/// This process's code-signing entitlements.
struct Entitlements(CFTypeRef);

impl Entitlements {
    fn of_this_process() -> Option<Self> {
        // SAFETY: a null allocator means the default one; the task is released in `drop`.
        let task = unsafe { SecTaskCreateFromSelf(ptr::null()) };
        (!task.is_null()).then_some(Self(task))
    }

    /// Calls `read` with the value of `name`, which is released afterwards.
    fn with<T>(&self, name: &str, read: impl FnOnce(CFTypeRef) -> Option<T>) -> Option<T> {
        // SAFETY: the bytes are valid UTF-8 of the given length; the string is released below.
        let key = unsafe {
            CFStringCreateWithBytes(ptr::null(), name.as_ptr(), name.len() as isize, UTF8, 0)
        };
        if key.is_null() {
            return None;
        }
        // SAFETY: `self.0` is a live task and `key` a live string; the value, if any, is ours.
        let value = unsafe { SecTaskCopyValueForEntitlement(self.0, key, ptr::null_mut()) };
        // SAFETY: created above and not used again.
        unsafe { CFRelease(key) };
        if value.is_null() {
            return None;
        }
        let read = read(value);
        // SAFETY: copied above, so owned here, and not used again.
        unsafe { CFRelease(value) };
        read
    }

    /// Whether `name` is the boolean true.
    fn is_on(&self, name: &str) -> bool {
        self.with(name, |value| {
            // SAFETY: `value` is a live CoreFoundation object; its type is checked first.
            unsafe {
                (CFGetTypeID(value) == CFBooleanGetTypeID()).then(|| CFBooleanGetValue(value) != 0)
            }
        })
        .unwrap_or(false)
    }

    /// The first string in the array `name`.
    fn first_text(&self, name: &str) -> Option<String> {
        self.with(name, |value| {
            // SAFETY: `value` is a live CoreFoundation object; the types of it and of its first
            // element are checked before use, and the element is borrowed, not owned.
            unsafe {
                if CFGetTypeID(value) != CFArrayGetTypeID() || CFArrayGetCount(value) < 1 {
                    return None;
                }
                let first = CFArrayGetValueAtIndex(value, 0);
                if first.is_null() || CFGetTypeID(first) != CFStringGetTypeID() {
                    return None;
                }
                let mut buffer = [0 as c_char; 256];
                (CFStringGetCString(first, buffer.as_mut_ptr(), buffer.len() as isize, UTF8) != 0)
                    .then(|| {
                        CStr::from_ptr(buffer.as_ptr())
                            .to_string_lossy()
                            .into_owned()
                    })
            }
        })
    }
}

impl Drop for Entitlements {
    fn drop(&mut self) {
        // SAFETY: created by `SecTaskCreateFromSelf` and released only here.
        unsafe { CFRelease(self.0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_process_outside_the_sandbox_keeps_its_usual_place() {
        // Test binaries are not sandboxed and carry no app group.
        let mine = Entitlements::of_this_process().expect("this process's entitlements");
        assert!(!mine.is_on("com.apple.security.app-sandbox"));
        assert_eq!(
            mine.first_text("com.apple.security.application-groups"),
            None
        );
        assert_eq!(sandbox_dir(), None);
        assert!(!is_sandboxed());
    }
}
