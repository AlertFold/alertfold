#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    secret: &'a str,
    prefixed: bool,
    signature: &'a str,
    body: &'a [u8],
}

fuzz_target!(|input: Input<'_>| {
    let sig = if input.prefixed {
        format!("sha256={}", input.signature)
    } else {
        input.signature.to_owned()
    };
    let _ = alertfold::sources::github::is_signed(input.secret, &sig, input.body);
});
