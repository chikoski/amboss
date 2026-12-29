// Deny-all WASI 0.3 stub component wired strictly to `amboss-js-guest` in `compose.wac`
// so `js-guest` never receives host filesystem, environment, stdio, or exit capabilities.
// Built `#![no_std]` so the stub itself carries zero host WASI imports.

#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::panic::PanicInfo;

struct BumpAlloc;

const HEAP_SIZE: usize = 64 * 1024;
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];
static mut HEAP_POS: usize = 0;

unsafe impl GlobalAlloc for BumpAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let align = layout.align().max(1);
        let pos = unsafe { HEAP_POS };
        let aligned = (pos + align - 1) & !(align - 1);
        let end = match aligned.checked_add(layout.size()) {
            Some(e) if e <= HEAP_SIZE => e,
            _ => core::arch::wasm32::unreachable(),
        };
        unsafe {
            HEAP_POS = end;
            core::ptr::addr_of_mut!(HEAP).cast::<u8>().add(aligned)
        }
    }
    unsafe fn dealloc(&self, _ptr: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static ALLOC: BumpAlloc = BumpAlloc;

/// Canonical ABI reallocation entrypoint required by the Wasm Component Model.
///
/// # Safety
/// Must be called according to the Canonical ABI `cabi_realloc` contract:
/// `align` must be a non-zero power of two, and when `old_ptr` is non-null with
/// `old_size > 0` it must point to a valid previously allocated region of at least
/// `old_size` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cabi_realloc(
    old_ptr: *mut u8,
    old_size: usize,
    align: usize,
    new_size: usize,
) -> *mut u8 {
    if new_size == 0 {
        return align as *mut u8;
    }
    let Ok(layout) = Layout::from_size_align(new_size, align) else {
        core::arch::wasm32::unreachable();
    };
    let new_ptr = unsafe { ALLOC.alloc(layout) };
    if new_ptr.is_null() {
        core::arch::wasm32::unreachable();
    }
    if !old_ptr.is_null() && old_size > 0 {
        unsafe {
            core::ptr::copy_nonoverlapping(old_ptr, new_ptr, old_size.min(new_size));
        }
    }
    new_ptr
}

#[unsafe(no_mangle)]
pub extern "C" fn __wasm_task_hook(_arg: i32) {}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    core::arch::wasm32::unreachable()
}

wit_bindgen::generate!({
    path: "wit",
    world: "stub",
    generate_all,
});

use wit_bindgen::{FutureReader, StreamReader};

struct Stub;

struct StubTerminalInput;
struct StubTerminalOutput;
struct StubDescriptor;

impl exports::wasi::cli::environment::Guest for Stub {
    fn get_environment() -> Vec<(String, String)> {
        Vec::new()
    }
    fn get_arguments() -> Vec<String> {
        Vec::new()
    }
    fn get_initial_cwd() -> Option<String> {
        None
    }
}

impl exports::wasi::cli::exit::Guest for Stub {
    fn exit(_status: Result<(), ()>) {}
    fn exit_with_code(_status_code: u8) {}
}

impl exports::wasi::cli::stdin::Guest for Stub {
    fn read_via_stream() -> (
        StreamReader<u8>,
        FutureReader<Result<(), exports::wasi::cli::types::ErrorCode>>,
    ) {
        let (_tx, rx) = wit_stream::new();
        let (ftx, frx) = wit_future::new(|| Ok(()));
        drop(ftx);
        (rx, frx)
    }
}

impl exports::wasi::cli::stdout::Guest for Stub {
    fn write_via_stream(
        data: StreamReader<u8>,
    ) -> FutureReader<Result<(), exports::wasi::cli::types::ErrorCode>> {
        drop(data);
        let (ftx, frx) = wit_future::new(|| Err(exports::wasi::cli::types::ErrorCode::Io));
        drop(ftx);
        frx
    }
}

impl exports::wasi::cli::stderr::Guest for Stub {
    fn write_via_stream(
        data: StreamReader<u8>,
    ) -> FutureReader<Result<(), exports::wasi::cli::types::ErrorCode>> {
        drop(data);
        let (ftx, frx) = wit_future::new(|| Err(exports::wasi::cli::types::ErrorCode::Io));
        drop(ftx);
        frx
    }
}

impl exports::wasi::cli::terminal_input::GuestTerminalInput for StubTerminalInput {}

impl exports::wasi::cli::terminal_input::Guest for Stub {
    type TerminalInput = StubTerminalInput;
}

impl exports::wasi::cli::terminal_output::GuestTerminalOutput for StubTerminalOutput {}

impl exports::wasi::cli::terminal_output::Guest for Stub {
    type TerminalOutput = StubTerminalOutput;
}

impl exports::wasi::cli::terminal_stdin::Guest for Stub {
    fn get_terminal_stdin() -> Option<exports::wasi::cli::terminal_input::TerminalInput> {
        None
    }
}

impl exports::wasi::cli::terminal_stdout::Guest for Stub {
    fn get_terminal_stdout() -> Option<exports::wasi::cli::terminal_output::TerminalOutput> {
        None
    }
}

impl exports::wasi::cli::terminal_stderr::Guest for Stub {
    fn get_terminal_stderr() -> Option<exports::wasi::cli::terminal_output::TerminalOutput> {
        None
    }
}

impl exports::wasi::filesystem::types::GuestDescriptor for StubDescriptor {
    fn read_via_stream(
        &self,
        _offset: exports::wasi::filesystem::types::Filesize,
    ) -> (
        StreamReader<u8>,
        FutureReader<Result<(), exports::wasi::filesystem::types::ErrorCode>>,
    ) {
        let (_tx, rx) = wit_stream::new();
        let (ftx, frx) =
            wit_future::new(|| Err(exports::wasi::filesystem::types::ErrorCode::NotPermitted));
        drop(ftx);
        (rx, frx)
    }

    fn write_via_stream(
        &self,
        data: StreamReader<u8>,
        _offset: exports::wasi::filesystem::types::Filesize,
    ) -> FutureReader<Result<(), exports::wasi::filesystem::types::ErrorCode>> {
        drop(data);
        let (ftx, frx) =
            wit_future::new(|| Err(exports::wasi::filesystem::types::ErrorCode::NotPermitted));
        drop(ftx);
        frx
    }

    fn append_via_stream(
        &self,
        data: StreamReader<u8>,
    ) -> FutureReader<Result<(), exports::wasi::filesystem::types::ErrorCode>> {
        drop(data);
        let (ftx, frx) =
            wit_future::new(|| Err(exports::wasi::filesystem::types::ErrorCode::NotPermitted));
        drop(ftx);
        frx
    }

    async fn get_flags(
        &self,
    ) -> Result<
        exports::wasi::filesystem::types::DescriptorFlags,
        exports::wasi::filesystem::types::ErrorCode,
    > {
        Err(exports::wasi::filesystem::types::ErrorCode::NotPermitted)
    }

    async fn stat(
        &self,
    ) -> Result<
        exports::wasi::filesystem::types::DescriptorStat,
        exports::wasi::filesystem::types::ErrorCode,
    > {
        Err(exports::wasi::filesystem::types::ErrorCode::NotPermitted)
    }

    async fn metadata_hash(
        &self,
    ) -> Result<
        exports::wasi::filesystem::types::MetadataHashValue,
        exports::wasi::filesystem::types::ErrorCode,
    > {
        Err(exports::wasi::filesystem::types::ErrorCode::NotPermitted)
    }
}

impl exports::wasi::filesystem::types::Guest for Stub {
    type Descriptor = StubDescriptor;
}

impl exports::wasi::filesystem::preopens::Guest for Stub {
    fn get_directories() -> Vec<(exports::wasi::filesystem::types::Descriptor, String)> {
        Vec::new()
    }
}

export!(Stub);
