# Protocol Security, Supply-Chain & Covert Channel Telemetry (v5.0.0)

This specification documents the 7 new protocol, identity, container supply-chain, and steganography analyzers introduced in **SENTINEL CTI Engine v5.0.0**.

---

## 1. HTTP/3 QUIC JA4Q Transport Fingerprinting (`JA4QFingerprintProcessor`)
Profiles QUIC Initial packet versions, ALPN tokens, and transport parameter hashes to identify custom `quic-go` C2 implants (Sliver, Merlin) and legacy Draft-29 covert tunnels.

## 2. DNSSEC Validation & Downgrade Detection (`DNSSECValidationProcessor`)
Flags `bogus` RRSIG responses, DS-present downgrade stripping (`insecure` with active DS record), and deprecated cryptographic signing algorithms (`RSAMD5`, `DSA`, `RSASHA1`).

## 3. Email Authentication Spoofing Analyzer (`SPFDMARCSpoofingProcessor`)
Scores Business Email Compromise (BEC) and phishing domain spoofing risk across permissive `+all` SPF directives and non-enforcing `p=none` DMARC records.

## 4. JWT Algorithm Confusion & Header Injection (`JWTAlgorithmConfusionProcessor`)
Decodes Base64URL JWT headers to detect `alg: none` signature bypasses, directory traversal/SQLi in `kid` parameters, and internal/HTTP `jku` SSRF probes.

## 5. WebSocket C2 Covert Channel Detection (`WebSocketC2FrameProcessor`)
Flags RFC 6455 unmasked client frame violations, fixed-length low-variance binary heartbeats, and oversized binary exfiltration frames.

## 6. OCI Container Image Digest Validator (`ContainerImageDigestProcessor`)
Evaluates container supply-chain posture by penalizing mutable `:latest` tags and unpinned third-party container registries while verifying `@sha256:` pinned images on trusted registries.

## 7. LSB Steganography PoV Chi-Square Detector (`StegoLSBPayloadDetector`)
Performs adjacent Pair-of-Values $(2k, 2k+1)$ chi-square equalization analysis and LSB bit-plane parity checks to surface steganographic C2 payloads embedded in media files.
