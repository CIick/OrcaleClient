# OrcaleClient

A custom Wizard101 client. Long-term goal: stand up a working client that authenticates against KingsIsle servers, parses world data from local game files, and renders/plays the game without `WizardGraphicalClient.exe`.

## Status

Milestone 1 — TCP connect to a KI login server and parse the first frame the server sends.

## Build & run

```
dotnet build
dotnet run
# or against a custom endpoint:
dotnet run -- login.us.wizard101.com 12000
```

Expected output: a `CONTROL opcode=0x00 (SESSION_OFFER)` frame with a short hex payload.

## Layout

- `Program.cs` — entry point.
- `Frame.cs` — frame header parser, reads `0xF00D`-magic frames off a `Stream`.
- `docs/WIRE_FORMAT.md` — wire format spec, with confidence tags + sources for each fact. Read this before adding parsers.

## Adjacent resources (not in this repo)

- `../keys/keyring.json` — extracted RSA pubkeys from `WizardGraphicalClient.exe` (see `docs/WIRE_FORMAT.md` §6).
- `../tools/ki-keyring/` — the Go tool used to produce `keyring.json`.

## Roadmap

1. ✅ TCP connect + parse one frame.
2. Read frames in a loop, log SESSION_OFFER's full body to disk for byte-level analysis (resolves `WIRE_FORMAT.md` §3 LIKELY → CONFIRMED).
3. Implement SESSION_ACCEPT — load `keyring.json`, RSA-OAEP-encrypt an AES session key, send.
4. Authenticate via `LoginMessages` (USER_AUTHEN_V2).
5. Receive game-server redirect, reconnect, get to character-select.
