# Changelog

## Unreleased (planned v0.2.0)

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
- srvsvc: counts read from the stub are bounded in 64 bits.
- Fuzz targets `FuzzResponseDecoders` and `FuzzNetShareEnumAllDecode`.

## v0.1.1

- Fix a data race on the shared encode/encrypt buffers: a send abandoned by its
  context while the writer goroutine was still writing no longer lets the next
  send re-encode over that packet (the race was reported in `session.encrypt`
  under `-race`; it also exists upstream in CloudSoda/go-smb2).

## v0.1.0

- `Negotiator.RequireEncryption`, `Session.Encrypted()`, `Share.Encrypted()`.
