import NIOSSL

/// What ``AxiamClient/postQuantumKexAvailable`` answers: per TLS transport this SDK ships,
/// whether that transport offers the hybrid post-quantum key-exchange group `X25519MLKEM768`
/// in this runtime, as configured (CONTRACT.md §6.2 rule 4, contract 1.70).
///
/// This SDK ships one TLS transport, REST, so the record has one member. It ships no gRPC
/// transport and no AMQP client (§22.11: a reactor runs over a caller-supplied
/// `ReactorTransport`, whose TLS is the caller's), so there is nothing for this SDK to report
/// for either.
///
/// `true` means the transport *offers* the group, first. Whether a connection *negotiates* it is
/// the server's choice among what was offered; AXIAM's listeners take the client's first
/// supported preference, so against AXIAM 1.5.0 or later it is negotiated. `false` never means a
/// connection fails: below the floor the handshake proceeds with classical key exchange (§6.2
/// rule 2).
public struct PostQuantumKexAvailability: Sendable, Equatable, Hashable, CustomStringConvertible {
    /// The REST transport (the `AsyncHTTPClient` this SDK builds from ``AxiamConfig``).
    public let rest: Bool

    public init(rest: Bool) {
        self.rest = rest
    }

    public var description: String { "PostQuantumKexAvailability(rest: \(rest))" }
}

/// The §6.2 rule 4 derivation, kept apart from the transport so the suite can exercise it on a
/// configuration of its choosing.
enum PostQuantumKex {
    /// Whether a client built from `tls` offers `X25519MLKEM768` as its first key-exchange group.
    ///
    /// Derived, not asserted (rule 4): all three must hold.
    ///
    /// 1. The configuration lists the group **first** in `curves`. A `nil` list would leave the
    ///    offer to swift-nio-ssl's default, which this SDK does not read back, so it answers
    ///    `false`; the SDK always sets the list itself (``AxiamConfig/keyExchangeGroups``).
    /// 2. TLS 1.3 is not ruled out: key-share groups exist only in TLS 1.3.
    /// 3. The TLS library linked into this build accepts the list: BoringSSL's
    ///    `SSL_CTX_set1_group_ids` refuses a group it does not implement, so building an
    ///    `NIOSSLContext` from the configuration is the runtime's own answer. This is local work
    ///    — no socket is opened.
    static func offers(_ tls: TLSConfiguration) -> Bool {
        guard tls.curves?.first == .x25519_MLKEM768 else { return false }
        if let maximum = tls.maximumTLSVersion, maximum != .tlsv13 { return false }
        return (try? NIOSSLContext(configuration: tls)) != nil
    }
}
