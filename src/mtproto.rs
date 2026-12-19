use aes::Aes256;
use ctr::cipher::{KeyIvInit, StreamCipher};
use rand::{thread_rng, Rng};
use sha2::{Digest, Sha256};

pub const HANDSHAKE_LEN: usize = 64;
pub const SKIP_LEN: usize = 8;
pub const PREKEY_LEN: usize = 32;
pub const IV_LEN: usize = 16;
pub const PROTO_TAG_POS: usize = 56;
pub const DC_IDX_POS: usize = 60;

pub const PROTO_TAG_ABRIDGED: [u8; 4] = [0xEF, 0xEF, 0xEF, 0xEF];
pub const PROTO_TAG_INTERMEDIATE: [u8; 4] = [0xEE, 0xEE, 0xEE, 0xEE];
pub const PROTO_TAG_SECURE: [u8; 4] = [0xDD, 0xDD, 0xDD, 0xDD];

const RESERVED_FIRST_BYTE: u8 = 0xEF;
const RESERVED_STARTS: [[u8; 4]; 7] = [
    *b"HEAD",
    *b"POST",
    *b"GET ",
    [0xEE, 0xEE, 0xEE, 0xEE],
    [0xDD, 0xDD, 0xDD, 0xDD],
    [0x16, 0x03, 0x01, 0x02],
    *b"OPTI",
];
const RESERVED_CONTINUE: [u8; 4] = [0, 0, 0, 0];

type Aes256Ctr = ctr::Ctr128BE<Aes256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientInit {
    pub dc_id: u16,
    pub is_media: bool,
    pub proto_tag: [u8; 4],
    pub prekey_and_iv: [u8; PREKEY_LEN + IV_LEN],
}

pub fn parse_client_init(handshake: &[u8; HANDSHAKE_LEN], secret: &[u8]) -> Option<ClientInit> {
    let prekey_and_iv = &handshake[SKIP_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];
    let dec_prekey = &prekey_and_iv[..PREKEY_LEN];
    let dec_iv = &prekey_and_iv[PREKEY_LEN..];

    let dec_key = {
        let mut h = Sha256::new();
        h.update(dec_prekey);
        h.update(secret);
        h.finalize()
    };

    let mut decrypted = *handshake;
    let mut cipher = Aes256Ctr::new(dec_key.as_slice().into(), dec_iv.into());
    cipher.apply_keystream(&mut decrypted);

    let mut proto_tag = [0u8; 4];
    proto_tag.copy_from_slice(&decrypted[PROTO_TAG_POS..PROTO_TAG_POS + 4]);
    if !matches!(
        proto_tag,
        PROTO_TAG_ABRIDGED | PROTO_TAG_INTERMEDIATE | PROTO_TAG_SECURE
    ) {
        return None;
    }

    let dc_idx = i16::from_le_bytes([decrypted[DC_IDX_POS], decrypted[DC_IDX_POS + 1]]);
    let mut pk = [0u8; PREKEY_LEN + IV_LEN];
    pk.copy_from_slice(prekey_and_iv);

    Some(ClientInit {
        dc_id: dc_idx.unsigned_abs(),
        is_media: dc_idx < 0,
        proto_tag,
        prekey_and_iv: pk,
    })
}

pub fn generate_relay_init(proto_tag: [u8; 4], dc_idx: i16) -> [u8; HANDSHAKE_LEN] {
    let mut rnd = [0u8; HANDSHAKE_LEN];
    loop {
        thread_rng().fill(&mut rnd[..]);
        if rnd[0] == RESERVED_FIRST_BYTE {
            continue;
        }
        let start: [u8; 4] = rnd[..4].try_into().unwrap();
        if RESERVED_STARTS.contains(&start) {
            continue;
        }
        let cont: [u8; 4] = rnd[4..8].try_into().unwrap();
        if cont == RESERVED_CONTINUE {
            continue;
        }
        break;
    }

    let enc_key = &rnd[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
    let enc_iv = &rnd[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];

    let mut encrypted_full = rnd;
    let mut cipher = Aes256Ctr::new(enc_key.into(), enc_iv.into());
    cipher.apply_keystream(&mut encrypted_full);

    let mut tail_plain = [0u8; 8];
    tail_plain[..4].copy_from_slice(&proto_tag);
    tail_plain[4..6].copy_from_slice(&dc_idx.to_le_bytes());
    thread_rng().fill(&mut tail_plain[6..8]);

    let mut result = rnd;
    for i in 0..8 {
        let keystream = encrypted_full[PROTO_TAG_POS + i] ^ rnd[PROTO_TAG_POS + i];
        result[PROTO_TAG_POS + i] = tail_plain[i] ^ keystream;
    }
    result
}

pub struct CryptoCtx {
    pub clt_dec: Aes256Ctr,
    pub clt_enc: Aes256Ctr,
    pub tg_enc: Aes256Ctr,
    pub tg_dec: Aes256Ctr,
}

fn ctr_stream(key: &[u8], iv: &[u8]) -> Aes256Ctr {
    Aes256Ctr::new(key.into(), iv.into())
}

fn sha256_with_secret(prekey: &[u8], secret: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(prekey);
    h.update(secret);
    h.finalize().into()
}

pub fn build_crypto_ctx(
    client_prekey_iv: &[u8; 48],
    secret: &[u8],
    relay_init: &[u8; 64],
) -> CryptoCtx {
    let dec_key = sha256_with_secret(&client_prekey_iv[..32], secret);
    let mut clt_dec = ctr_stream(&dec_key, &client_prekey_iv[32..48]);
    clt_dec.apply_keystream(&mut [0u8; 64]);

    let rev: Vec<u8> = client_prekey_iv.iter().rev().copied().collect();
    let enc_key = sha256_with_secret(&rev[..32], secret);
    let clt_enc = ctr_stream(&enc_key, &rev[32..48]);

    let mut tg_enc = ctr_stream(&relay_init[8..40], &relay_init[40..56]);
    tg_enc.apply_keystream(&mut [0u8; 64]);

    let rev_relay: Vec<u8> = relay_init[8..56].iter().rev().copied().collect();
    let tg_dec = ctr_stream(&rev_relay[..32], &rev_relay[32..48]);

    CryptoCtx {
        clt_dec,
        clt_enc,
        tg_enc,
        tg_dec,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dc_view(block: &[u8; HANDSHAKE_LEN]) -> ([u8; 4], i16) {
        let enc_key = &block[SKIP_LEN..SKIP_LEN + PREKEY_LEN];
        let enc_iv = &block[SKIP_LEN + PREKEY_LEN..SKIP_LEN + PREKEY_LEN + IV_LEN];
        let mut plain = *block;
        let mut c = Aes256Ctr::new(enc_key.into(), enc_iv.into());
        c.apply_keystream(&mut plain);
        let mut tag = [0u8; 4];
        tag.copy_from_slice(&plain[PROTO_TAG_POS..PROTO_TAG_POS + 4]);
        let dc = i16::from_le_bytes([plain[DC_IDX_POS], plain[DC_IDX_POS + 1]]);
        (tag, dc)
    }

    #[test]
    fn relay_init_round_trips_tag_and_dc() {
        for &(tag, dc) in &[
            (PROTO_TAG_INTERMEDIATE, 2i16),
            (PROTO_TAG_SECURE, -4i16),
            (PROTO_TAG_ABRIDGED, 203i16),
        ] {
            let block = generate_relay_init(tag, dc);
            let (got_tag, got_dc) = dc_view(&block);
            assert_eq!(got_tag, tag);
            assert_eq!(got_dc, dc);
        }
    }

    #[test]
    fn relay_init_avoids_reserved_prefixes() {
        for _ in 0..200 {
            let b = generate_relay_init(PROTO_TAG_INTERMEDIATE, 1);
            assert_ne!(b[0], RESERVED_FIRST_BYTE);
            assert_ne!(&b[4..8], &RESERVED_CONTINUE[..]);
        }
    }

    #[test]
    fn rejects_unknown_tag() {
        let block = [0x42u8; HANDSHAKE_LEN];
        assert!(parse_client_init(&block, &[0u8; 16]).is_none());
    }
}

#[cfg(test)]
mod ctx_tests {
    use super::*;

    #[test]
    fn client_decryptor_is_fast_forwarded_past_init() {
        let prekey_iv = [5u8; 48];
        let secret = [1u8; 16];
        let relay = generate_relay_init(PROTO_TAG_INTERMEDIATE, 2);
        let mut ctx = build_crypto_ctx(&prekey_iv, &secret, &relay);

        let mut got = [0u8; 16];
        ctx.clt_dec.apply_keystream(&mut got);

        let key = sha256_with_secret(&prekey_iv[..32], &secret);
        let mut fresh = ctr_stream(&key, &prekey_iv[32..48]);
        let mut expect = [0u8; 80];
        fresh.apply_keystream(&mut expect);
        assert_eq!(&got[..], &expect[64..80]);
    }
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;

    pub struct TestClient {
        pub handshake: [u8; HANDSHAKE_LEN],
        pub enc: Aes256Ctr,
        pub dec: Aes256Ctr,
    }

    pub fn test_client(secret: &[u8], tag: [u8; 4], dc_idx: i16) -> TestClient {
        let mut raw = [0u8; HANDSHAKE_LEN];
        thread_rng().fill(&mut raw[..]);
        let prekey_iv: [u8; 48] = raw[SKIP_LEN..SKIP_LEN + 48].try_into().unwrap();

        let key = sha256_with_secret(&prekey_iv[..32], secret);
        let mut enc = ctr_stream(&key, &prekey_iv[32..48]);
        let mut keystream = [0u8; HANDSHAKE_LEN];
        enc.apply_keystream(&mut keystream);

        let mut tail = [0u8; 8];
        tail[..4].copy_from_slice(&tag);
        tail[4..6].copy_from_slice(&dc_idx.to_le_bytes());
        for i in 0..8 {
            raw[PROTO_TAG_POS + i] = tail[i] ^ keystream[PROTO_TAG_POS + i];
        }

        let rev: Vec<u8> = prekey_iv.iter().rev().copied().collect();
        let dec_key = sha256_with_secret(&rev[..32], secret);
        let dec = ctr_stream(&dec_key, &rev[32..48]);
        TestClient {
            handshake: raw,
            enc,
            dec,
        }
    }

    pub fn dc_ciphers(init: &[u8; HANDSHAKE_LEN]) -> (Aes256Ctr, Aes256Ctr) {
        let mut dec = ctr_stream(&init[8..40], &init[40..56]);
        dec.apply_keystream(&mut [0u8; HANDSHAKE_LEN]);
        let rev: Vec<u8> = init[8..56].iter().rev().copied().collect();
        let enc = ctr_stream(&rev[..32], &rev[32..48]);
        (dec, enc)
    }
}
