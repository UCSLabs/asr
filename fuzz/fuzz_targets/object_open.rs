#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    asr_fuzz::object_open::check(data);
});
