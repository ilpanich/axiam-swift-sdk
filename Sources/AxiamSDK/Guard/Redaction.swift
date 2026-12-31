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

// Every address of a lock report is personal data (CONTRACT.md §27.18).

extension AccountLockReport: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "AccountLockReport(id: \(id), userID: \(userID), status: \(status), addresses: [SENSITIVE])"
    }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: ["id": id, "userID": userID, "addresses": "[SENSITIVE]"], displayStyle: .struct)
    }
}

extension AddressChange: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String { "AddressChange(changedAt: \(changedAt), addresses: [SENSITIVE])" }

    public var debugDescription: String { description }

    public var customMirror: Mirror {
        Mirror(self, children: ["changedAt": changedAt, "addresses": "[SENSITIVE]"], displayStyle: .struct)
    }
}
