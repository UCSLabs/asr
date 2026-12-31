#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    asr_fuzz::key_unwrap::check(data);
});
