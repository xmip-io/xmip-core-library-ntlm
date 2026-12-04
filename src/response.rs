//! The `NTLMv2` response ([MS-NLMP] section 3.3.2): what a client computes
//! from a password and the server's challenge, and what a server that holds
//! the password, or its NT hash, computes again to prove it.
//!
//! ```text
//! NT hash        MD4(UTF-16LE(password))                       NTOWFv1
//! response key   HMAC-MD5(NT hash, UTF-16LE(UPPER(user) + domain))   NTOWFv2
//! NTProofStr     HMAC-MD5(response key, server challenge + blob)
//! NT response    NTProofStr + blob
//! LMv2 response  HMAC-MD5(response key, server challenge + client
//!                challenge) + client challenge
//! session base   HMAC-MD5(response key, NTProofStr), the key exchange key
//! MIC            HMAC-MD5(exported session key, NEGOTIATE + CHALLENGE +
//!                AUTHENTICATE with its MIC zero)               3.1.5.1.2
//! ```
//!
//! Written once, here, beneath every caller, inward and outward alike: the
//! `ntlm` module's gate, which verifies a response and its MIC against the
//! hash a node holds, and its presenter, which answers a server's
//! challenge with the password a secret holds (ADR-0019 clause 3,
//! amendment 2026-12-04); and the SMB transport's far end, which checks a
//! logon against the one login it is given. Until 2026-11-25 the gate held
//! the response key and the keyed hash, and nothing computed a response;
//! until 2026-12-04 the SMB transport's client computed one itself, and the
//! gate alone computed the session key and the MIC.

use md4::Md4;
use md5::{Digest, Md5};

use crate::authenticate::{MIC_LENGTH, MIC_OFFSET};

/// The NT hash of `password`: MD4 over its UTF-16LE form.
#[must_use]
pub fn nt_hash(password: &str) -> [u8; 16] {
    Md4::digest(codec::utf16::encode(password)).into()
}

/// HMAC-MD5 under `key` over `parts` in order, MS-NLMP's one keyed hash: the
/// estate's HMAC construction (`codec::digest::hmac_by`) over MD5.
#[must_use]
pub fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    codec::digest::hmac_by(|data| Md5::digest(data).into(), key, &parts.concat())
}

/// The response key, `NTOWFv2`: HMAC-MD5 under the NT `hash` over the
/// uppercased `user` then the `domain` as the client spells it, UTF-16LE.
#[must_use]
pub fn response_key(hash: &[u8; 16], user: &str, domain: &str) -> [u8; 16] {
    let user = codec::utf16::encode(&user.to_uppercase());
    hmac_md5(hash, &[&user, &codec::utf16::encode(domain)])
}

/// The `NTProofStr` under the response `key`: HMAC-MD5 over the server's
/// eight-byte `challenge` then the client's `blob`.
#[must_use]
pub fn proof(key: &[u8; 16], challenge: &[u8; 8], blob: &[u8]) -> [u8; 16] {
    hmac_md5(key, &[challenge, blob])
}

/// The `NtChallengeResponse` a client sends: the [`proof`] under `key`,
/// then the `blob` it covers.
#[must_use]
pub fn nt_response(key: &[u8; 16], challenge: &[u8; 8], blob: &[u8]) -> Vec<u8> {
    let mut response = proof(key, challenge, blob).to_vec();
    response.extend_from_slice(blob);
    response
}

/// The `LmChallengeResponse` under `NTLMv2`, `LMv2`: HMAC-MD5 under the
/// response `key` over the server's `challenge` then the client's eight
/// bytes, and those eight bytes. A client sends it where the server's
/// target information carries no time, and `Z(24)` where it does
/// ([MS-NLMP] 3.1.5.1.2).
#[must_use]
pub fn lm_response(key: &[u8; 16], challenge: &[u8; 8], client_nonce: &[u8; 8]) -> Vec<u8> {
    let mut response = hmac_md5(key, &[challenge, client_nonce]).to_vec();
    response.extend_from_slice(client_nonce);
    response
}

/// The session base key under `NTLMv2`, which is its key exchange key too
/// (3.3.2, 3.4.5.1): HMAC-MD5 under the response `key` over the `proof`,
/// the `NTProofStr`.
#[must_use]
pub fn session_base_key(key: &[u8; 16], proof: &[u8; 16]) -> [u8; 16] {
    hmac_md5(key, &[proof])
}

/// The MIC over one handshake (3.1.5.1.2): HMAC-MD5 under the exported
/// session `key` over the NEGOTIATE, the CHALLENGE and the AUTHENTICATE
/// message as sent, the sixteen bytes at [`MIC_OFFSET`] counted as zero.
/// `None` where the AUTHENTICATE is too short to carry one.
#[must_use]
pub fn mic(
    key: &[u8; 16],
    negotiate: &[u8],
    challenge: &[u8],
    authenticate: &[u8],
) -> Option<[u8; 16]> {
    let after = authenticate.get(MIC_OFFSET + MIC_LENGTH..)?;
    Some(hmac_md5(
        key,
        &[
            negotiate,
            challenge,
            &authenticate[..MIC_OFFSET],
            &[0u8; MIC_LENGTH],
            after,
        ],
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn the_nt_hash_and_the_response_key_of_a_known_password_are_the_published_ones() {
        // MS-NLMP 4.2.1: the password "Password" hashes to this.
        assert_eq!(
            codec::hex::encode(&nt_hash("Password")),
            "a4f49c406510bdcab6824ee7c30fd852"
        );
        // MS-NLMP 4.2.4.1.1: NTOWFv2 for User, Domain, Password.
        assert_eq!(
            codec::hex::encode(&response_key(&nt_hash("Password"), "User", "Domain")),
            "0c868a403bfd7a93a3001ef22ef02e3f"
        );
    }

    /// MS-NLMP 4.2.4's server challenge, and its client's.
    pub(crate) const SERVER: [u8; 8] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
    pub(crate) const CLIENT: [u8; 8] = [0xaa; 8];

    #[test]
    fn the_lmv2_response_and_the_session_base_key_are_ms_nlmp_4_2_4s() {
        // MS-NLMP 4.2.4.2.1 and 4.2.4.1.2: User, Domain, Password.
        let key = response_key(&nt_hash("Password"), "User", "Domain");
        assert_eq!(
            codec::hex::encode(&lm_response(&key, &SERVER, &CLIENT)),
            "86c35097ac9cec102554764a57cccc19aaaaaaaaaaaaaaaa"
        );
        let proof: [u8; 16] = codec::hex::decode("68cd0ab851e51c96aabc927bebef6a1c")
            .expect("hex")
            .try_into()
            .expect("sixteen");
        assert_eq!(
            codec::hex::encode(&session_base_key(&key, &proof)),
            "8de40ccadbc14a82f15cb0ad0de95ca3"
        );
    }

    #[test]
    fn the_mic_covers_the_three_messages_with_its_own_bytes_zero() {
        let key = [7u8; 16];
        let mut authenticate = vec![0x33u8; MIC_OFFSET + MIC_LENGTH + 8];
        let mut zeroed = authenticate.clone();
        zeroed[MIC_OFFSET..MIC_OFFSET + MIC_LENGTH].fill(0);

        let sealed = mic(&key, b"one", b"two", &authenticate).expect("long enough");
        assert_eq!(sealed, hmac_md5(&key, &[b"one", b"two", &zeroed]));

        authenticate[MIC_OFFSET..MIC_OFFSET + MIC_LENGTH].copy_from_slice(&sealed);
        assert_eq!(
            mic(&key, b"one", b"two", &authenticate),
            Some(sealed),
            "what it carries is no part of it"
        );
        assert_eq!(
            mic(&key, b"one", b"two", &authenticate[..MIC_OFFSET + 4]),
            None
        );
    }

    #[test]
    fn a_response_is_its_proof_over_the_challenge_then_its_blob() {
        let key = response_key(&nt_hash("Password"), "User", "Domain");
        let blob = [0x22; 28];
        let response = nt_response(&key, &[1; 8], &blob);
        assert_eq!(response[..16], proof(&key, &[1; 8], &blob));
        assert_eq!(response[16..], blob);
        assert_ne!(
            proof(&key, &[2; 8], &blob),
            proof(&key, &[1; 8], &blob),
            "another challenge, another proof"
        );
    }
}
