#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    unsafe {
        let r = foocks_sq::fsq_report(data.as_ptr(), data.len());
        foocks_sq::fsq_free(r);
    }
});
