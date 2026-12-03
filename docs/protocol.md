# How Roast Works

> [!NOTE]
> This section assumes some familiarity with AWS IAM roles but not intimate
> knowledge of AWS internals.

For a quick overview and getting started, see the [README](../README.md). For
security considerations and limitations, see [SECURITY.md](../SECURITY.md).

## Protocol Overview

**tl;dr:**

1. Using SigV4 signed `sts.GetCallerIdentity` requests to provide a proof of
   identity with an attached ephemeral CA public key
2. Generate ephemeral client & server TLS certificates and use them to establish
   an mTLS verified connection

## High-Level Walkthrough

1. Client initiates a connection to the server
2. Both parties perform a Roast handshake:
   - Generate and exchange signed hello messages
   - Verify signatures and validate peer identities using AWS STS
   - Confirm peer roles are allowed to connect
3. Upon successful handshake, each side generates their ephemeral certificates
4. A standard Go `crypto/tls` handshake is performed using these certificates
5. TLS channel is established for application data and the `net.Conn` is
   returned for the caller to use

## Algorithms

Roast's TLS connection uses post-quantum algorithms, following what Go's crypto
libraries recommend:

- **TLS 1.3 only.**
- **Key exchange: `X25519MLKEM768`**, the X25519 + ML-KEM-768 hybrid that
  `crypto/tls` prefers by default. Roast offers and accepts no other group, so
  a peer that can only do classical elliptic-curve key exchange fails the
  handshake rather than negotiating down.
- **Certificates: ML-DSA-44** (FIPS 204) keys and signatures for the ephemeral
  CA and leaf certificates. This is the parameter set the `crypto/mldsa`
  documentation recommends for most applications. Leaf certificates carry only
  the `DigitalSignature` key usage. Roast does not yet require ML-DSA-44 from
  its peer: a peer that presents classical (ECDSA) certificates is still
  accepted. Rejecting such peers is planned for a following release.

These require **Go 1.27 or later**, the first release with `crypto/mldsa` and
ML-DSA support in `crypto/x509` and `crypto/tls`. A program built with
`GOFIPS140=v1.0.0` cannot generate ML-DSA keys, so every Roast handshake it
attempts fails with an error saying ML-DSA is unavailable in that FIPS module.

**Size of the hello.** An ML-DSA-44 CA certificate is about 5.4 KB of PEM
(P-256 was about 0.5 KB). The hello carries it base64-encoded in JSON, so the
signed `GetCallerIdentity` body each side sends, and its peer replays to STS, is
about 7.2 KB.

**Earlier versions.** Earlier Roast releases present P-256 ECDSA certificates.
Whether one connects to this release depends on how its program was built:

- With a go line (the Go version in `go.mod`) below 1.24, it does not offer
  `X25519MLKEM768` and fails this release's key exchange.
- With Go 1.24 to 1.26 and a go line of 1.24 or later, it negotiates
  `X25519MLKEM768`, then the handshake fails on the certificates, because
  those Go versions do not support ML-DSA signatures.
- With Go 1.27 and a go line of 1.24 or later, it negotiates `X25519MLKEM768`
  and connects with its P-256 certificates, which this release still accepts.
  The Roast release that first requires Go 1.27 always falls in this case, so
  it always connects to this one.

Upgrade both ends of a connection; the following release will refuse peers
that present P-256 certificates.

**The STS call is the caller's to secure.** Verifying a hello makes an HTTPS
request to AWS STS. That request goes through the `http.RoundTripper` passed
to `gcisigner.NewVerifier` (`http.DefaultTransport` when it is nil, which is
what `NewDialer` and `NewListener` use). Roast does not pin the key exchange or
certificate algorithms of that connection. Go's default transport offers
`X25519MLKEM768` first, but the certificates STS serves, and whether it agrees to
a post-quantum key exchange, are up to AWS. If you need guarantees there,
set the `Dialer.Verifier` or `Listener.Verifier` field to a
`gcisigner.NewVerifier` built with a transport configured for them.

## SigV4 + GetCallerIdentity == `Sign(🥳)`

AWS's primary authentication mechanism (SigV4) is one of the most robust pieces
of authentication technology in widespread use today. As an authentication
mechanism, it provides significantly more than a simple identity tokens (a.k.a.
Bearer Tokens). It ensures that AWS can validate not only which identity sent
the request, but also the integrity of the entire request, including the HTTP
method, chosen headers, and body.

AWS has an API called `GetCallerIdentity` which allows anyone with AWS
Credentials to ask "Who am I?". This is normally used by humans for debugging.

However, we can combine these two together by:

- Constructing a GetCallerIdentity request with a body containing the arbitrary
  bytes we want to "sign"
- Using an AWS SDK and available AWS credentials to generate a signature for
  this request

The signature guarantees both the sender's AWS identity and the integrity of the
message. This means we can pass this "signed request" to anyone else who can
make a network request to AWS, and they can verify it came from "us" and that no
one has tampered with the data we're sharing.

This approach turns AWS credentials into a generic bytes signing method,
allowing integrity-assured and authenticated message exchange without
introducing additional "key distribution problems" beyond the one you've already
solved by using AWS's identity system.

## Connection Sequence Diagrams

### Full Setup Sequence

This is a high level diagram showing a summarized description of the Roast
connection setup sequence.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server

    rect rgb(70, 130, 180)
        Note over C,S: Roast Authentication Protocol

        C->>S: ClientHello

        Note over S: Verify ClientHello with AWS STS

        S->>C: ServerHello

        Note over C: Verify ServerHello with AWS STS
    end

    Note over C,S: Normal mTLS with<br/>exchanged certs

    Note over C,S: Application data<br/>over authenticated mTLS
```

### Roast Handshake in detail

This diagram provides a step-by-step walkthrough of the Roast handshake.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    participant AWS as AWS STS

    C<<->>S: TCP Connection Establishment

    rect rgb(70, 130, 180)
        Note left of C: Roast mutual authentication

        C->>C: Generate an ephemeral CA
        C->>C: SigV4Sign(ClientHello, ClientIdentity)
        C->>S: SignedClientHello

        rect rgb(205, 133, 63)
            Note left of S: ClientHello verification
            S->>AWS: SigV4Verify(SignedClientHello)
            AWS-->>S: ClientIdentity
            S->>S: Verify ClientIdentity is an allowed peer
        end

        S->>S: Generate an ephemeral CA
        S->>S: SigV4Sign(ServerHello, ServerIdentity)
        S->>C: SignedServerHello

        rect rgb(60, 179, 113)
            Note left of C: ServerHello verification
            C->>AWS: SigV4Verify(SignedServerHello)
            AWS-->>C: ServerIdentity
            C->>C: Verify ServerIdentity is an allowed peer
        end
    end

    rect rgb(147, 112, 219)
        par Generate certs
            C->>C: Generate TLS Cert signed by local CA
            S->>S: Generate TLS Cert signed by local CA
        end
        C->>S: TLS ClientHello
        S->>C: TLS ServerHello
    end

    Note over C,S: Application data<br/>over authenticated mTLS
```
