#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    secret: &'a str,
    signature: &'a str,
    body: &'a [u8],
}

fuzz_target!(|input: Input<'_>| {
    let _ = alertfold::sources::github::is_signed(input.secret, input.signature, input.body);
});
