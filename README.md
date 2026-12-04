# xmip-core-library-ntlm

The NTLM message layout of [MS-NLMP] section 2.2, read and written: the three
messages of one handshake and the `NTLMv2` client challenge a response
carries; and the `NTLMv2` arithmetic, sections 3.3.2 and 3.1.5.1.2, computed
once for both directions. What a message proves stays with the gate that
proves it.

| Item | What it is |
| --- | --- |
| `MessageType` | Which of the three a message says it is, after the `NTLMSSP` signature |
| `Negotiate` | The client's NEGOTIATE (type 1): its flags, and a domain and workstation it may name |
| `Challenge` | The server's CHALLENGE (type 2): its flags, its eight-byte nonce, its name and target information |
| `Authenticate` | The client's AUTHENTICATE (type 3): its names, both responses, the session key, the flags, and the MIC at offset 72 |
| `ClientChallenge` | The blob of an `NTLMv2` response: when it was made, the target it names and whether that came from an untrusted source, whether a MIC was written, and the channel it is bound to; written over the server's target information, its time among it (`to_blob_over`, `server_time`), and closed by the four zero bytes 3.3.2's `temp` ends with |
| `flags` | The negotiate flags the estate reads or writes |
| `response` | The `NTLMv2` arithmetic: the NT hash (MD4), the response key `NTOWFv2`, the `NTProofStr`, the NT response, the `LMv2` response, the session base key and the MIC over the three messages, each HMAC-MD5 the estate's (`codec::digest::hmac_by`) |

Names are UTF-16 through `xmip-core-library-codec` where Unicode was
negotiated, else one byte a character.

`identify/ntlm` reads the claim out of an AUTHENTICATE message and
`authenticate/ntlm` verifies its response and its MIC, each through this
crate; `authenticate/ntlm`'s presenter writes a client's NEGOTIATE and
AUTHENTICATE with it, and the SMB transport a guest's, its far end reading
all three. Until 2026-09-24 the identity capability held the one reader the
two gates shared, the second gate read the CHALLENGE's nonce and the MIC by
offset, and the SMB transport carried a counted-field simplification of its
own that no other NTLM speaker would have understood (ADR-0050, amendment
2026-09-24).

The `NTLMv2` arithmetic is computed once, in `response`, beneath both
directions (ADR-0019 clause 3, amendment 2026-12-04): `authenticate/ntlm`'s
presenter answers a server's challenge with the password a secret holds, and
its gate computes the response, the session key and the MIC again from the
hash a node holds to verify one; the SMB transport's far end checks a logon
with it. The tests hold it to MS-NLMP 4.2.4's worked example. Until
2026-11-25 the gate held the response key and the keyed hash, and nothing
computed a response; until 2026-12-04 the SMB transport's client computed
one itself, and only the gate computed the session key and the MIC.

`architecture.toml` carries the maturity.
