#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::alloc::{GlobalAlloc, Layout, System};

/// Wipes memory on free, so a secret's value does not linger in this process after it went to the service.
struct ZeroOnFree;

// SAFETY: defers to System; only writes within the block being freed. The default realloc goes through dealloc.
unsafe impl GlobalAlloc for ZeroOnFree {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        std::ptr::write_bytes(p, 0, l.size());
        System.dealloc(p, l)
    }
}

#[global_allocator]
static ALLOC: ZeroOnFree = ZeroOnFree;

fn main() {
    plexar_vault_desktop_lib::run()
}
