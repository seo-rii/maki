//! maki-format refuses a configured byte limit above the ceiling that
//! maki-crypto's admission clamps every byte budget to. Neither crate
//! depends on the other, so each keeps its own copy of the value; this
//! crate links both and checks that they agree.

#[test]
fn the_configured_byte_ceiling_is_the_admission_ceiling() {
    assert_eq!(
        maki_format::config::MAX_ADMISSION_BYTES,
        maki_crypto::flow::MAX_ADMISSION_BYTES
    );
}
