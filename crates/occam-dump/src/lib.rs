//! Minidump inspection, out-of-process hung-PID snapshots, live thread stacks, and second-chance crash catching (`occam-dump`).

#![allow(unsafe_op_in_unsafe_fn)]

pub mod inspect;
#[cfg(windows)]
pub mod live;

pub use inspect::{
    DumpHandle, DumpModule, DumpRegisters, DumpReport, DumpStackFrame, DumpThread,
    ExceptionSummary, InspectOptions, inspect_minidump, validate_diagnostic_mdmp,
};

#[cfg(windows)]
pub use live::{
    CatchOptions, CatchReport, DIAG_MINIDUMP_TYPE, ExtraImage, LiveStackReport, LiveThreadStack,
    SnapshotOptions, SnapshotReceipt, capture_live_stacks, catch_crash, snapshot_process,
};

/// Map common Windows NTSTATUS / exception codes to readable names.
pub fn exception_code_name(code: u32) -> &'static str {
    match code {
        0xC000_0005 => "EXCEPTION_ACCESS_VIOLATION",
        0xC000_0006 => "EXCEPTION_IN_PAGE_ERROR",
        0xC000_0008 => "EXCEPTION_INVALID_HANDLE",
        0xC000_001D => "EXCEPTION_ILLEGAL_INSTRUCTION",
        0xC000_0025 => "EXCEPTION_NONCONTINUABLE_EXCEPTION",
        0xC000_0026 => "EXCEPTION_INVALID_DISPOSITION",
        0xC000_008C => "EXCEPTION_ARRAY_BOUNDS_EXCEEDED",
        0xC000_008D => "EXCEPTION_FLT_DENORMAL_OPERAND",
        0xC000_008E => "EXCEPTION_FLT_DIVIDE_BY_ZERO",
        0xC000_0094 => "EXCEPTION_INT_DIVIDE_BY_ZERO",
        0xC000_0095 => "EXCEPTION_INT_OVERFLOW",
        0xC000_0096 => "EXCEPTION_PRIV_INSTRUCTION",
        0xC000_00FD => "EXCEPTION_STACK_OVERFLOW",
        0xC000_0374 => "STATUS_HEAP_CORRUPTION",
        0xC000_0409 => "STATUS_STACK_BUFFER_OVERRUN",
        0xC000_0417 => "STATUS_INVALID_CRUNTIME_PARAMETER",
        0x8000_0001 => "EXCEPTION_GUARD_PAGE",
        0x8000_0002 => "EXCEPTION_DATATYPE_MISALIGNMENT",
        0x8000_0003 => "EXCEPTION_BREAKPOINT",
        0x8000_0004 => "EXCEPTION_SINGLE_STEP",
        0xE06D_7363 => "CPP_EH_EXCEPTION",
        0x4001_0006 => "DBG_PRINTEXCEPTION_C",
        _ => "UNKNOWN_EXCEPTION",
    }
}
