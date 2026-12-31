#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    asr_fuzz::kem_unwrap::check(data);
});
