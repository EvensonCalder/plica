use std::ptr::NonNull;
use std::sync::OnceLock;
use thiserror::Error;

/// Native puzzle profile group size per Relay V1 specification (463 nonces per seed).
pub const HASHWX_GROUP_SIZE: u64 = 463;

#[repr(C)]
struct HashWxRawCtx {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashWxMode {
    Interpreted = 0,
    Compiled = 1,
}

unsafe extern "C" {
    fn hashwx_alloc(mode: HashWxMode) -> *mut HashWxRawCtx;
    fn hashwx_make(ctx: *mut HashWxRawCtx, seed: *const u8);
    fn hashwx_exec(ctx: *const HashWxRawCtx, input: u64) -> u64;
    fn hashwx_free(ctx: *mut HashWxRawCtx);
    fn plica_hashwx_jit_probe() -> std::ffi::c_int;
}

#[derive(Debug, Error)]
pub enum HashWxError {
    #[error("HashWX mode {0:?} is not supported on this platform")]
    Unsupported(HashWxMode),
    #[error("HashWX failed to allocate context")]
    AllocationFailed,
}

/// Safe owned wrapper around a `hashwx_ctx*`.
/// Not `Sync` because `make` mutates internal program buffers, but safe to `Send` across threads.
/// Execution is only exposed through [`HashWxProgram`], making uninitialized `exec` impossible at compile time.
pub struct HashWx {
    ptr: NonNull<HashWxRawCtx>,
    mode: HashWxMode,
}

/// Borrowed handle to a compiled/generated HashWX program ready for execution.
pub struct HashWxProgram<'a> {
    ctx: &'a HashWx,
}

impl HashWxProgram<'_> {
    /// Execute the generated HashWX program on `nonce`.
    #[inline]
    pub fn exec(&self, nonce: u64) -> u64 {
        unsafe { hashwx_exec(self.ctx.ptr.as_ptr(), nonce) }
    }
}

// SAFETY: Each `HashWx` exclusively owns its C heap/JIT allocation and requires `&mut self` for mutation.
unsafe impl Send for HashWx {}

fn jit_supported() -> bool {
    static JIT_OK: OnceLock<bool> = OnceLock::new();
    *JIT_OK.get_or_init(|| unsafe { plica_hashwx_jit_probe() != 0 })
}

impl HashWx {
    /// Allocate a HashWX instance in the requested execution mode.
    pub fn new(mode: HashWxMode) -> Result<Self, HashWxError> {
        if mode == HashWxMode::Compiled && !jit_supported() {
            return Err(HashWxError::Unsupported(HashWxMode::Compiled));
        }
        let raw = unsafe { hashwx_alloc(mode) };
        if raw.is_null() {
            return Err(HashWxError::AllocationFailed);
        }
        if raw as isize == -1 {
            return Err(HashWxError::Unsupported(mode));
        }
        let ptr = NonNull::new(raw).ok_or(HashWxError::AllocationFailed)?;
        Ok(Self { ptr, mode })
    }

    /// Allocate a fast solver instance (Compiled JIT if supported and RW->RX->RW works, otherwise Interpreted).
    pub fn new_solver() -> Result<Self, HashWxError> {
        match Self::new(HashWxMode::Compiled) {
            Ok(h) => Ok(h),
            Err(HashWxError::Unsupported(_) | HashWxError::AllocationFailed) => {
                Self::new(HashWxMode::Interpreted)
            }
        }
    }

    /// Allocate a safe server verifier instance (Interpreted, avoids JIT W^X overhead/surface).
    pub fn new_verifier() -> Result<Self, HashWxError> {
        Self::new(HashWxMode::Interpreted)
    }

    pub fn mode(&self) -> HashWxMode {
        self.mode
    }

    /// Generate the HashWX program for a 32-byte seed and return an executable [`HashWxProgram`] handle.
    pub fn make(&mut self, seed: &[u8; 32]) -> HashWxProgram<'_> {
        unsafe {
            hashwx_make(self.ptr.as_ptr(), seed.as_ptr());
        }
        HashWxProgram { ctx: self }
    }
}

impl Drop for HashWx {
    fn drop(&mut self) {
        unsafe {
            hashwx_free(self.ptr.as_ptr());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_v1_0_0_test_vectors() {
        let mut seed1 = [0u8; 32];
        let s1 = b"This is a test seed for hashwx";
        seed1[..s1.len()].copy_from_slice(s1);

        let mut seed2 = [0u8; 32];
        let s2 = b"Lorem ipsum dolor sit amet";
        seed2[..s2.len()].copy_from_slice(s2);

        let counter1: u64 = 0;
        let counter2: u64 = 123456;
        let counter3: u64 = 987654321123456789;

        let expected1: u64 = 0x973684176f8ee362;
        let expected2: u64 = 0x401983bb07d69b07;
        let expected3: u64 = 0x4af38d834a9a8d3d;
        let expected4: u64 = 0x6a8a5514432e17a3;

        let mut interp = HashWx::new(HashWxMode::Interpreted).expect("interpreted mode");
        {
            let p1 = interp.make(&seed1);
            assert_eq!(p1.exec(counter1), expected1);
            assert_eq!(p1.exec(counter2), expected2);
        }
        {
            let p2 = interp.make(&seed2);
            assert_eq!(p2.exec(counter2), expected3);
            assert_eq!(p2.exec(counter3), expected4);
        }

        if let Ok(mut jit) = HashWx::new(HashWxMode::Compiled) {
            {
                let p1 = jit.make(&seed1);
                assert_eq!(p1.exec(counter1), expected1);
                assert_eq!(p1.exec(counter2), expected2);
            }
            {
                let p2 = jit.make(&seed2);
                assert_eq!(p2.exec(counter2), expected3);
                assert_eq!(p2.exec(counter3), expected4);
            }
        }
    }
}
