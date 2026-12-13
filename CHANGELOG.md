# Changelog

## Unreleased

- Tests: committed fuzz corpus for every remaining fuzz target (msrpc, ntlm,
  spnego, srvsvc), and bomb tests asserting a refusal, with bounded allocation,
  for oversized lengths and offsets in the NTLM challenge, NTLM attribute
  list, SPNEGO DER and RPC response fragment decoders.

## v0.3.4

- Fix: the TREE_DISCONNECT and LOGOFF that close a failed validation are sent
  even when the caller's context is already cancelled (bounded by a 5 s grace
  each).
- Remove the unused `conn.terminated` flag: one mechanism stops sends on a
  closed transport (the transport is closed last, in `abort` only; a dead one
  fails every send through `conn.err`).
- Tests: the "nothing sent after the close" assertion now counts writes on the
  client end of the pipe, and a silent server asserts the grace bound.

## v0.3.3

- Fix: every failed validate negotiate now closes in the order of [MS-SMB2]
  3.2.4.23: TREE_DISCONNECT, then LOGOFF, then the transport (v0.3.2 closed
  the transport first and then tried to send the TREE_DISCONNECT on it, and
  only a mismatch logged the session off). Nothing is sent once the transport
  is closed.

## v0.3.2

- Security: a validate negotiate failure of any kind (including other signed
  error statuses such as INSUFFICIENT_RESOURCES, and malformed answers) now
  terminates the connection; a mismatch also logs the session off, as
  [MS-SMB2] 3.2.5.14.12 and 3.2.4.23 require.
- Security: a signed NOT_SUPPORTED, INVALID_DEVICE_REQUEST or FILE_CLOSED is
  tolerated only below dialect 3.0; a 3.0/3.0.2 server must implement the IOCTL
  (3.3.5.15.12), so the answer is a downgrade and is refused.
- Add `Negotiator.SkipSecureNegotiate` (RequireSecureNegotiate = FALSE,
  INSECURE) for legacy servers answering with unsigned errors.
- Tests: default signing-required paths on 3.0 and 3.0.2; committed fuzz
  corpus for `FuzzValidateDecrypted`.

## v0.3.1

- Security: a signed `FSCTL_VALIDATE_NEGOTIATE_INFO` is sent after the first
  tree connect whenever 3.x was offered and 3.1.1 was not negotiated (3.0,
  3.0.2, or a downgrade to 2.x). An unsigned or forged answer, a mismatch or
  ACCESS_DENIED refuses the mount and closes the connection; a
  signed STATUS_NOT_SUPPORTED, INVALID_DEVICE_REQUEST or FILE_CLOSED is
  tolerated. Guest and anonymous sessions are not validated.
- Security: signatures are compared in constant time (`crypto/subtle`).
- Security: a decrypted message is dropped unless its size, packet header and
  session id agree with its transform header.
- Security: a transport frame larger than any negotiated message is refused
  before its buffer is allocated.
- Security: a server answering an SMB2 NEGOTIATE with the wildcard dialect
  (0x02FF, which only answers an SMB1 negotiate) is refused instead of retried:
  the retry offered 2.1 only, so a forged reply could hide a downgrade from
  validate negotiate. This also ends the endless retry loop.
- Fix: `TreeDisconnectResponse.Size` counted no header.
- Tests: fuzz corpus for the response decoders and the negotiate path, bomb
  test under a memory limit, fake-server tests for the new refusals.

## v0.3.0

- BREAKING (secure default, audit GS-1): message signing is now REQUIRED
  unless the caller opts out with `Negotiator.AllowUnsigned` (INSECURE). The
  client offers SIGNING_REQUIRED, refuses a server whose negotiate response
  advertises no signing support, refuses guest and anonymous sessions (they
  cannot sign), and refuses every unsigned or badly signed response
  (encrypted messages remain exempt, per MS-SMB2 3.2.5.1.3). SMB 3.1.1
  negotiate responses without the pre-authentication integrity context, and a
  dialect the client did not offer, are refused. `RequireMessageSigning` is
  kept but is now implied; combining it with `AllowUnsigned` is an error.
- The debug logger is enabled by `GO_SMB2_DEBUG` instead of the generic
  `DEBUG` variable (audit GS-2). It logs skipped packets and read-loop errors
  only, never keys or payloads.
- CI: Go 1.27.5 in go.yml, staticcheck pinned through tools/govulncheck.

- Session setup: the final SESSION_SETUP response is now checked like the
  first. A guest or anonymous session is refused when signing is required, the
  final flags may not change whether the session can sign, and the final
  response signature is verified (MS-SMB2 3.2.5.3.1; a SMB 3.1.1 final response
  must be signed). A server that sets SMB2_SESSION_FLAG_ENCRYPT_DATA on a
  session with no cipher is refused with an error.
- Decoders: security buffer, create context, ioctl and negotiate context
  accessors bound offset and length in a wider type, and the FSCC decoders
  `SrvRequestResumeKeyResponse`, `FileDirectoryInformation` and
  `FileQuotaInformation` check their minimum length in `IsInvalid`.
- A share flagged SMB2_SHAREFLAG_ENCRYPT_DATA on a session with no cipher is
  refused at tree connect, and `encrypt`/`decrypt` return an error without a
  cipher. A plaintext response on a session whose server set
  SMB2_SESSION_FLAG_ENCRYPT_DATA is refused, as is a plaintext response to a
  request made on a share flagged SMB2_SHAREFLAG_ENCRYPT_DATA (decided from the
  request's tree, not from the TreeId in the response).
- Negotiate context `Data`, hash context `Salt` and the symbolic link reparse
  decoders compute offsets and lengths in a wider type (16-bit and 32-bit wraps).
- NTLM: fixed-size AV pairs (MsvAvFlags, MsvAvTimestamp, MsvAvChannelBindings)
  are checked for their length; `Unseal` refuses a message shorter than its
  signature.
- srvsvc: counts read from the stub are bounded in 64 bits and by the stub length.
- CI: a linux/386 test lane.
- Fuzz targets for `internal/ntlm`, `internal/spnego`, `internal/msrpc`, and
  `FuzzResponseDecoders` and `FuzzNetShareEnumAllDecode`.

## v0.1.1

- Fix a data race on the shared encode/encrypt buffers: a send abandoned by its
  context while the writer goroutine was still writing no longer lets the next
  send re-encode over that packet (the race was reported in `session.encrypt`
  under `-race`; it also exists upstream in CloudSoda/go-smb2).

## v0.1.0

- `Negotiator.RequireEncryption`, `Session.Encrypted()`, `Share.Encrypted()`.
