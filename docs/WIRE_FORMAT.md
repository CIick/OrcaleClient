# OrcaleClient — Wire Format Spec

KingsIsle's Wizard101 protocol, as the OrcaleClient C# implementation will target it.

Each fact has a **confidence tag** and a **source list**, so when something later turns out wrong we know which assumption to revisit:

- **CONFIRMED** — at least 2 independent sources agree (e.g. netpack hooks + Kronos Grimoire docs + ki-keyring source). Build on these directly.
- **LIKELY** — one source we trust (live memory hooks, executed code), no contradicting source. Implement, but flag the spot in code so we double-check during integration.
- **UNVERIFIED** — only ProxyPatch's draft notes, or inferred from static analysis without runtime check. Do **not** code against these without first proving them on real traffic or via Ghidra/Cheat Engine.

Sources used:
- **netpack** (`WizRE/netpack/`) — memory-hooked the live client; what it documents has been observed against real traffic
- **ki-keyring** (cedws, `WizRE/Orcale/tools/ki-keyring/`) — Go source we built and ran successfully against the live binary
- **Kronos Grimoire** (`https://kronos-project.github.io/grimoire/`) — independent W101 protocol docs by the Kronos server-emulator project
- **ProxyPatch** (`WizRE/ProxyPatch/`) — author's prior project, **never tested** against real traffic; treat as hypothesis source only

All multi-byte integers are little-endian unless explicitly noted.

---

## 1. Frame layout

**Confidence: CONFIRMED**
Sources: netpack `proto_utils.nim:121–139`, Grimoire `internals/protocol/framing.html`.

### Small frame (body length < 0x8000)

```
offset  size  field
0x00    u16   magic           = 0xF00D
0x02    u16   body_length     (little-endian)
0x04    ...   body            (see §2)
```

### Large frame (body length ≥ 0x8000)

```
offset  size  field
0x00    u16   magic           = 0xF00D
0x02    u16   marker          = 0x8000
0x04    u32   body_length     (little-endian)
0x08    ...   body            (see §2)
```

The deserializer chooses small-vs-large by reading the second `u16`: if it equals `0x8000`, it's a large frame and the next 4 bytes are the real length; otherwise that `u16` *is* the length.

---

## 2. Body structure

**Confidence: CONFIRMED**
Sources: netpack `proto_utils.nim:133–139`, Grimoire `internals/protocol/framing.html`.

```
offset  size  field
0x00    u8    is_control      (0 = data message, nonzero = control message)
0x01    u8    opcode          (control opcode if is_control != 0; ignored for data)
0x02    u16   reserved        (always 0)
0x04    ...   payload         (control: §3; data: §4)
```

---

## 3. Control messages

**Confidence: CONFIRMED for opcode list, MEDIUM for SESSION_OFFER/ACCEPT body layouts.**
Sources: netpack `proto_utils.nim:52–62`, netpack README §145–217, Grimoire `internals/protocol/control.html`.

### Opcodes

| Opcode | Name              | Direction | Notes                                 |
|--------|-------------------|-----------|---------------------------------------|
| 0x00   | SESSION_OFFER     | S → C     | Always the first frame on a new TCP   |
| 0x03   | KEEP_ALIVE        | both      | Heartbeat; respond with KEEP_ALIVE_RSP|
| 0x04   | KEEP_ALIVE_RSP    | both      | Response to KEEP_ALIVE                |
| 0x05   | SESSION_ACCEPT    | C → S     | Completes the handshake               |

Opcodes 0x01 and 0x02 exist but their purpose is undocumented in any source we trust. Do not send them; log if observed.

### SESSION_OFFER body  *(CONFIRMED — diffed 8 fresh captures plus 1 prior, all 300 bytes; offsets and field meanings settled by stability analysis)*

Capture set: `Orcale/captures/session_offer_*.bin` (9 frames). Diff tool: `Orcale/notes/diff_offers.py`.

```
offset  size   field                  source / behavior
0x00    u16    session_id             monotonic +2 per connection within a window — server-side counter
0x02    u32    timestamp_high         CONST = 0 across all captures — upper half of (effectively unused) u64 timestamp
0x06    u32    unix_timestamp_sec     varies; matches wall clock at capture time
0x0A    u32    milliseconds_into_sec  varies; high u16 of this u32 is always 0 (so realistically a u16 ms field)
0x0E    u32    signed_msg_len         CONST = 0x119 (281) across all captures — length of the trailing signed-message blob
0x12    281 B  signed_msg             begins at 0x12, ends at 0x12A inclusive; structure below
0x12B   u8     trailing_null          = 0x00, universal frame trailing null (per Grimoire framing.html)
```

#### `signed_msg` internal layout (281 bytes = 25-byte signed_data || 256-byte RSA-2048 signature)

```
offset within signed_msg  absolute  field             behavior
+0x00 (1 B)               0x12      msg_type          CONST = 0x02 — likely a message-type/version tag
+0x01 (1 B)               0x13      sub_field         small int in {0,1,2,3} — varies
+0x02 (1 B)               0x14      rsa_key_operand   varies in {11, 56, 68, 205} — VERIFIED matches keyring ops
+0x03 (1 B)               0x15      rsa_exponent      CONST = 0x11 (17) — matches `e` of every keyring pubkey
+0x04 (2 B LE)            0x16      unknown_u16_a     limited values; high byte ∈ {0,1,5,6}
+0x06 (2 B LE)            0x18      unknown_u16_b     varies
+0x08 (1 B)               0x1A      flag              CONST = 0xF1 — purpose unknown
+0x09 (16 B)              0x1B-0x2A probable_aes_iv   high-entropy 16 bytes, exactly AES-128 block size — STRONGLY suspected to be the server-supplied AES-GCM nonce/IV for the upcoming session (cf §7)
+0x19 (256 B)             0x2B-0x12A rsa_signature    RSA-2048-sized; signs the 25-byte signed_data above so the client can verify offer authenticity using the operand-indexed pubkey
```

#### Validation hooks for OrcaleClient
- **Operand validation**: parse `rsa_key_operand` at 0x14, confirm it's a key in `keyring.json`. If not → reject the offer.
- **Signature verification**: CONFIRMED scheme — `RSA-PKCS1v15-SHA1` over the 25-byte signed_data (offsets 0x12-0x2A), with the operand-indexed pubkey, against the 256-byte signature (offsets 0x2B-0x12A). All 9 stored captures pass with this exact scheme; no other (PSS, SHA-256, or different data range) verifies. Implementation in `OrcaleClient/OfferVerifier.cs`.
- **Nonce extraction**: bytes 0x1B-0x2A are almost certainly the AES IV. Save them — see §7.

#### What's still unverified
- Exact semantics of `msg_type=0x02`, `sub_field`, `unknown_u16_a/b`, `flag=0xF1`. They sit inside signed_data, so the server can't be lying about them, but their meanings are unguessed. Most likely a build-id/version manifest the server uses to negotiate features.

### SESSION_ACCEPT body  *(LIKELY — derived from `kronos-project/moonlight` `SessionAcceptMessage.from_bytes()` + verified test fixture `ctrl_session_accept.bin`; structurally mirrors SESSION_OFFER)*

```
offset  size   field                  source / behavior
0x00    u16    reserved_start         = 0; moonlight asserts ==0 in test fixture
0x02    u32    timestamp_high         "weirdo" upper half — = 0 in observed traffic
0x06    u32    unix_timestamp_sec     client wall clock when ACCEPT is sent
0x0A    u32    milliseconds_into_sec  same convention as OFFER
0x0E    u16    session_id             ECHOED from SESSION_OFFER's session_id (0x00 of OFFER → 0x0E of ACCEPT)
0x10    u32    signed_msg_len         length of trailing encrypted blob; in moonlight fixture = 0x101 (257)
0x14    N B    signed_msg             RSA-2048-OAEP-SHA1 ciphertext (256 B) + a 1-byte preamble whose meaning is unverified — total N = 257 in fixture
end     u8     trailing_null          = 0x00
```

**The encrypted plaintext** (decrypted with the *server's* private key for the operand the client picked) is undocumented at bit level. ProxyPatch speculates it's `[AES-128 key (16 B)][AES IV (16 B)]` but that source is unverified and *also* contradicts our SESSION_OFFER analysis — if the IV is server-supplied via OFFER bytes 0x1B-0x2A, the client only needs to send the AES key.

**Working hypothesis for OrcaleClient construction**: encrypt 16 bytes of random AES key with `RSAES_OAEP_SHA(pubkey[operand])`, prepend the 1-byte mystery preamble, send.

If the handshake fails we can iterate: try without preamble, try `[key][iv]` (32 B encrypted), try `[iv][key]`. RSA-2048-OAEP-SHA1 plaintext capacity is ~214 bytes — there's room for several layouts.

**Critical differences from SESSION_OFFER:**
- `session_id` moves from offset 0x00 (OFFER) to 0x0E (ACCEPT). Same u16 value, different position.
- No operand byte — the client implicitly committed to the server's chosen operand by encrypting with that pubkey.
- The trailing `signed_msg` is encrypted, not signed. No signature; the OAEP padding plus the fact that only the right server can decrypt is the integrity check.

---

## 4. Data messages (`is_control == 0`)

**Confidence: CONFIRMED**
Sources: netpack `proto_utils.nim:141–152`, netpack README §154–162, Grimoire `internals/protocol/data.html`.

```
offset  size  field
0x00    u8    service_id      (which protocol; see §4.1)
0x01    u8    order           (1-based message index within the protocol's XML)
0x02    u16   length          (covers this header + dml_payload, NOT the trailing null)
0x04    ...   dml_payload     (typed fields per the protocol's XML; see §5)
end     u8    trailing_null   = 0x00, always present, NOT included in `length`
```

The trailing null is an absolute rule per Grimoire: "always appended after the payload but explicitly not considered by the length field."

### 4.1 Service IDs

| ID | Protocol               |
|----|------------------------|
| 1  | BaseMessages           |
| 2  | ExtendedBaseMessages   |
| 5  | GameMessages           |
| 7  | LoginMessages          |
| 8  | PatchMessages          |
| 9  | PetMessages            |
| 12 | WizardMessages         |
| 15 | MoveBehaviorMessages   |
| 16 | PhysicsBehaviorMessages|
| 19 | AISClientMessages      |
| 25 | SoblocksMessages       |
| 50 | HousingMessages        |
| 51 | WizCombatMessages      |

The `order` byte is **1-based, document-order** within the corresponding XML file (per netpack `DML_DECODING_FIX.md:6–9`). Do not derive it from message names or alphabetical order — read the XML and count.

---

## 5. DML type system

**Confidence: CONFIRMED**
Source: netpack `message_defs.nim:105–132`, observed against live traffic.

| Type  | Size      | Encoding                                         |
|-------|-----------|--------------------------------------------------|
| BYT   | 1         | i8                                               |
| UBYT  | 1         | u8                                               |
| SHRT  | 2         | i16, little-endian                               |
| USHRT | 2         | u16, little-endian                               |
| INT   | 4         | i32, little-endian                               |
| UINT  | 4         | u32, little-endian                               |
| FLT   | 4         | f32, little-endian (IEEE 754)                    |
| DBL   | 8         | f64, little-endian (IEEE 754)                    |
| GID   | 8         | u64, little-endian (Global ID)                   |
| STR   | variable  | `[len: u16 LE][data: len bytes ASCII/UTF-8]`     |
| WSTR  | variable  | `[len: u16 LE][data: len*2 bytes UTF-16LE]`      |

Note: the `len` field in STR/WSTR is **count of bytes/code-units, not characters**. WSTR's `len` is the number of UTF-16 code units (so total payload bytes = `len * 2`).

---

## 6. Keyring (RSA pubkey lookup)

**Confidence: CONFIRMED**
Source: ki-keyring source code, executed successfully against the live binary 2026-04-25.

The client embeds 5 RSA-2048 public keys in `WizardGraphicalClient.exe`, two-layer obfuscated. SESSION_OFFER's `rsa_key_operand` byte selects which one to use.

### What we have

`Orcale/keys/keyring.json` — output of `ki-keyring eject`, with the deobfuscated `public` field as base64 DER `SubjectPublicKeyInfo`.

### Operands present in the live binary (2026-04-25)

`{11, 56, 68, 77, 205}`. Other operand values from the server are an error.

### RSA exponent

**`e = 17` (0x11)**, not the standard 65537. Critical when wiring RSA-OAEP — pass `e=17` explicitly or .NET will default to 65537 and fail.

### Obfuscation scheme (informational; ki-keyring handles this for us)

Per-key bytes in the binary:
```
[length: u16 LE][cipher_type: u8][key: 16 bytes][iv: 16 bytes][keylen: u16 LE][ciphertext: keylen bytes, padded to block size]
```
(SPECK_64 is the exception: 12-byte key + 8-byte IV.)

To deobfuscate:
1. CBC-decrypt `ciphertext` with `key`, `iv`, and the cipher named by `cipher_type`.
2. Validate: `decrypted[0] ^ 0x30 == decrypted[1] ^ 0x82` — both should equal the operand. (DER `SEQUENCE` opener.)
3. XOR the entire decrypted buffer with `operand`.
4. The first `keylen` bytes are the DER `SubjectPublicKeyInfo`.

### Cipher types supported by the binary

| ID | Cipher      | Block size | Key/IV         |
|----|-------------|------------|----------------|
| 1  | SPECK_64    | 8 bytes    | 12 / 8         |
| 2  | ARIA        | 16 bytes   | 16 / 16        |
| 3  | CAMELLIA    | 16 bytes   | 16 / 16        |
| 4  | SEED        | 16 bytes   | 16 / 16        |
| 5  | LEA         | 16 bytes   | 16 / 16        |

The current Live binary uses {SEED, ARIA, LEA}. Future versions could swap.

### Re-extraction

When the game updates, re-run:
```
Orcale/tools/ki-keyring/ki-keyring.exe eject \
  --bin "C:/ProgramData/KingsIsle Entertainment/Wizard101/Bin/WizardGraphicalClient.exe" \
  > Orcale/keys/keyring.json
```

Operand bytes can change between revisions. Don't hard-code them; load from `keyring.json` at runtime.

---

## 7. Session encryption (post-SESSION_ACCEPT)

**Confidence: MEDIUM for algorithm/library, UNVERIFIED for nonce construction.**
Sources: netpack `GHIDRA_ANALYSIS_REPORT.md:244–258`, netpack README §220–233.

| Component        | Value                                    |
|------------------|------------------------------------------|
| Algorithm        | AES-128-GCM                              |
| Library          | CryptoPP 8.2.0 (matters for compat tests) |
| Key exchange     | RSA-2048 OAEP-SHA1                       |
| Counter (C → S)  | increments by **0x100** per message      |
| Counter (S → C)  | increments by **0x1000** per message     |

**Working hypothesis for the IV (LIKELY, derived from capture diff):** the 16 bytes at SESSION_OFFER offset 0x1B-0x2A are the initial AES nonce/IV. They're high-entropy across captures (16 bytes is exactly AES-128 block size), they're inside the RSA-signed signed_data so the server commits to them, and KI's protocol re-using a server-supplied IV would explain why ProxyPatch never figured out the construction (ProxyPatch is passive and doesn't read OFFER's signed_data).

**What's still genuinely unknown:**
- Whether CryptoPP's GCM mode here uses 12 bytes of the 16 directly or derives a 12-byte nonce by hashing/truncating
- Direction-specific construction: does C→S start at `(iv ^ 0)` and increment by 0x100, while S→C starts at `(iv ^ something)` and increments by 0x1000? netpack's increments are confirmed; the seeding logic is not.
- Whether the GCM tag is appended to ciphertext (standard) or split out
- Any AAD inputs

**Definitive confirmation requires Ghidra decompile** of `CreateRecvCipherContext` / `CreateSendCipherContext` (cf `Orcale/notes/ghidra_ce_analysis.md` for the live RVAs in r796858). That function shows the exact `SetIVAndKey` calls the client makes.

**Practical OrcaleClient plan** while AES is unblocked: implement up through SESSION_ACCEPT, then send a probe encrypted message and observe whether the server accepts/rejects with our IV-from-OFFER assumption. If it rejects, fall back to Ghidra reading.

#### Implementation status (as of step 4)

`OrcaleClient/AesGcmSession.cs` ships the AES-128-GCM pipe with a swappable `INonceStrategy`. The default `HypothesisLast12Strategy` takes the **last 12 bytes** of the 16-byte IV from `SESSION_OFFER 0x1B-0x2A` and XOR-overlays a u64 counter into the trailing 8 bytes. Per-direction strides applied externally: `+0x100` per outbound message (C→S), `+0x1000` per inbound (S→C), as netpack documented.

The `--test-aes` self-test validates the .NET `AesGcm` wiring round-trips correctly against itself for two messages in a row (counter advances in lockstep). It does NOT prove KI's server agrees with this strategy — that's empirical, gated on the live probe in step 5.

If the probe rejects: rotate to alternate strategies (first 12 bytes of IV; full 16-byte IV with CryptoPP-style truncation; counter as the entire nonce). The strategy interface keeps it a one-liner swap.

---

## 8. Connection flow

**Confidence: CONFIRMED for the multi-server topology, UNVERIFIED for exact post-login redirect mechanics.**
Sources: ProxyPatch README §313–333 (UNVERIFIED), netpack hooks confirm two-connection pattern.

```
1. TCP connect to login.us.wizard101.com:12000
   → server sends SESSION_OFFER
   → client sends SESSION_ACCEPT (encrypted thereafter? or plaintext for login?)
   → LoginMessages handshake (USER_AUTHEN_V2 or similar)
   → server returns assignment to a game server: lpcwizardprodNN.us.wizard101.com
2. Client disconnects, opens fresh TCP to assigned game server
   → SESSION_OFFER / SESSION_ACCEPT again
   → all subsequent traffic encrypted
```

**TODO during bring-up:** verify whether login-server traffic is ever encrypted. ProxyPatch's notes imply login is plaintext after the handshake formality — but ProxyPatch is unverified, and netpack's hooks operate at the post-decryption layer so they can't tell us. Hex-dump real login traffic at the TCP layer to settle this.

---

## What this spec is NOT

- A complete enumeration of every message in every protocol — those live in the XML files extracted from the game's `Messages/` archive (see `WizRE/Reference Material/Messages/` if present).
- A guide to game-state semantics (combat, movement, etc.) — that's a separate problem layer and is genuinely undocumented; we'll learn it by running OrcaleClient and watching what real servers send.
- Final. Every UNVERIFIED and MEDIUM item should get cross-checked during the first real handshake against KI servers, and this doc updated as a result.
