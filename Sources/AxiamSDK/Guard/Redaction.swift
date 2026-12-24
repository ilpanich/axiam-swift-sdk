// Request descriptions hold the caller's token; printing one must not (CONTRACT.md §7).

extension AxiamRequestContext: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "AxiamRequestContext(method: \(method ?? "nil"), headers: \(headers.keys.sorted()), "
            + "cookies: \(cookies.keys.sorted()))"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(
            self,
            children: ["method": method ?? "nil", "headers": headers.keys.sorted(), "cookies": cookies.keys.sorted()],
            displayStyle: .struct)
    }
}

extension DpopVerifier.Request: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "DpopVerifier.Request(httpMethod: \(httpMethod), accessToken: [SENSITIVE])"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: ["httpMethod": httpMethod, "accessToken": "[SENSITIVE]"], displayStyle: .struct)
    }
}
