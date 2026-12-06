# xmip-core-library-ntlm

The NT LAN Manager (NTLM) message layout of the NTLM Authentication
Protocol specification ([MS-NLMP]) section 2.2, read and written: the three
messages of one handshake and the `NTLMv2` client challenge a response
carries; and the `NTLMv2` arithmetic, sections 3.3.2 and 3.1.5.1.2, computed
once for both directions. What a message proves stays with the gate that
proves it.

| Item | What it is |
| --- | --- |
| `MessageType` | Which of the three a message says it is, after the `NTLMSSP` signature |
| `Negotiate` | The client's NEGOTIATE (type 1): its flags, and a domain and workstation it may name |
| `Challenge` | The server's CHALLENGE (type 2): its flags, its eight-byte nonce, its name and target information |
| `Authenticate` | The client's AUTHENTICATE (type 3): its names, both responses, the session key, the flags, and the message integrity code (MIC) at offset 72 |
| `ClientChallenge` | The blob of an `NTLMv2` response: when it was made, the target it names and whether that came from an untrusted source, whether a MIC was written, and the channel it is bound to; written over the server's target information, its time among it (`to_blob_over`, `server_time`), and closed by the four zero bytes 3.3.2's `temp` ends with |
| `flags` | The negotiate flags the estate reads or writes |
| `response` | The `NTLMv2` arithmetic: the NT hash (MD4), the response key `NTOWFv2`, the `NTProofStr`, the NT response, the `LMv2` response, the session base key and the MIC over the three messages, each HMAC-MD5 the estate's (`codec::digest::hmac_by`) |

Names are UTF-16 through `xmip-core-library-codec` where Unicode was
negotiated, else one byte a character.

`identify/ntlm` reads the claim out of an AUTHENTICATE message and
`authenticate/ntlm` verifies its response and its MIC, each through this
crate; `authenticate/ntlm`'s presenter writes a client's NEGOTIATE and
AUTHENTICATE with it, and the SMB transport a guest's, its far end reading
all three (ADR-0050, amendment 2026-09-24).

The `NTLMv2` arithmetic is computed once, in `response`, beneath both
directions (ADR-0019 clause 3, amendment 2026-12-04): `authenticate/ntlm`'s
presenter answers a server's challenge with the password a secret holds, and
its gate computes the response, the session key and the MIC again from the
hash a node holds to verify one; the SMB transport's far end checks a logon
with it. The tests hold it to MS-NLMP 4.2.4's worked example. A logon
names no workstation, no target service and no channel binding yet (open
problem 292).

`architecture.toml` carries the maturity.

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.

[MS-NLMP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-nlmp/
