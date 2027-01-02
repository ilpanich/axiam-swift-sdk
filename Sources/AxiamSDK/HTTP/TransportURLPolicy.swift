import Foundation

/// CONTRACT.md §6, "`https` only" (contract 1.77): every address this SDK sends a request to, or
/// hands out to be requested, is `https`, or `http` on a loopback host. There is no opt-out.
enum TransportURLPolicy {
    /// The host is read from `URL.host`, which is how the transport reads it; user information
    /// never counts as the host.
    static func allows(_ url: URL) -> Bool {
        guard let scheme = url.scheme?.lowercased(), let host = url.host, !host.isEmpty
        else { return false }
        return scheme == "https" || (scheme == "http" && isLoopbackHost(host))
    }

    /// Exactly `localhost` (ASCII case ignored), an IPv4 address in `127.0.0.0/8`, or `::1`.
    static func isLoopbackHost(_ host: String) -> Bool {
        if host == "::1" || host == "[::1]" { return true }
        if host.utf8.elementsEqual("localhost".utf8) || host.lowercased().utf8.elementsEqual("localhost".utf8) {
            return true
        }
        let parts = host.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count == 4 && parts[0] == "127" && parts.allSatisfy { part in
            part.utf8.allSatisfy { (UInt8(ascii: "0")...UInt8(ascii: "9")).contains($0) }
                && UInt8(part) != nil && (part == "0" || part.first != "0")
        }
    }

    /// `raw` as a URL a request may go to.
    ///
    /// - Parameter name: the option or discovery member that holds the address.
    /// - Throws: a validation ``NetworkError`` naming `name`.
    static func require(_ raw: String, name: String) throws -> URL {
        guard let url = URL(string: raw), allows(url) else { throw refusal(name) }
        return url
    }

    static func refusal(_ name: String) -> AxiamError {
        .network(NetworkError(
            "\(name) must be an https URL (http is accepted for a loopback host only); no request "
                + "was sent (CONTRACT.md §6)",
            statusCode: 400, isValidation: true))
    }
}
