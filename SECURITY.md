# Security Model

> [!IMPORTANT]
> If you have identified a security issue with Roast, please reach out via:
> [GitHub Security Advisories](https://github.com/thomasdesr/roast/security).

<!--
This comment is preventing Markdown formatters from combining these two block comments
-->

> [!WARNING]
> Roast is experimental security code that has not undergone significant
> security review by lots of people. Do not use in production systems.

This document describes Roast's security properties and requirements. For more
technical protocol details, see [docs/protocol.md](./docs/protocol.md).

## Authentication Process

**1. Roast Handshake: Exchange of signed GetCallerIdentity payloads:**

- Verifies the identity of both client and server using their AWS Identity
- Exchanges ephemeral connection information (CA public keys)
- Ensures that only authorized IAM roles can establish connections

**2. TLS:**

- Normal Go `crypto/tls` mTLS using the exchanged information from the handshake
- TLS 1.3 with `X25519MLKEM768` key exchange and ML-DSA-44 certificates. See
  [Algorithms](./docs/protocol.md#algorithms).

## Security Considerations

**Assumptions:**

- The security of new Roast connections is fundamentally limited by the security
  of your AWS credential management. If a malicious party can access IAM
  Credentials for a role in the allowed list, they will be able to initiate or
  receive new connections. Existing connections should be unaffected.

**Design Decisions:**

- **Bulkheads between each connection**: Every connection should not share state
  with any other. I.e. it should get its own everything (key material, nonces,
  etc). The goal being to ensure that the compromise of one connection should
  not affect either the integrity or confidentiality of any other.
- **Simple and Misuse Resistant**: The audience for this library is general
  software engineers. The bar for using Roast correctly must be "knowing who I'm
  supposed to be talking to". There cannot be multiple choices, or requiring
  detailed knowledge of how to configure TLS.
- **Modern TLS**: After the Roast Handshake, all communications use TLS 1.3
  with post-quantum key exchange and certificates.

## Known Security Pitfalls

Areas we were aware of during development:

- Hashicorp Vault + k8s-aws-authenticator GetCallerIdentity failures
- Replay attack considerations
- AWS credential scope and boundary enforcement

## Important Limitations

- **No formal security audit**: This implementation has not been reviewed by
  security professionals
- **Limited battle-testing**: The protocol and implementation have not been
  tested at scale
- **AWS service dependencies**: Any AWS STS service disruptions affect
  authentication
- **Credential management**: Your security posture depends entirely on AWS IAM
  credential management practices
