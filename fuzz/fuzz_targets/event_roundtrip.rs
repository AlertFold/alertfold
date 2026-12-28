#![no_main]

use alertfold_sdk::Event;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(event) = serde_json::from_slice::<Event>(data)
        && event.validate().is_ok()
    {
        let encoded = serde_json::to_vec(&event).expect("valid event serializes");
        let decoded: Event = serde_json::from_slice(&encoded).expect("encoded event parses");
        assert_eq!(event, decoded);
    }
});
