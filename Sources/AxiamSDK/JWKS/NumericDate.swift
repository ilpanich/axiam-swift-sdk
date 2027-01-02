import Foundation

/// CONTRACT.md §10.1 "Time claims" (contract 1.75): `exp`, `nbf` and `iat` of every token this SDK
/// judges, and the `exp` of a permission entry, are finite JSON numbers from 0 to the end of the
/// year 9999, a fraction included. The check runs on the raw payload, before any conversion or
/// arithmetic.
enum NumericDate {
    static let range: ClosedRange<Double> = 0...253_402_300_799

    /// Whether every one of `exp`, `nbf` and `iat` that `payload` carries is a time; `null` is not.
    static func claimsAreValid(_ payload: [String: ManagementJSON]) -> Bool {
        ["exp", "nbf", "iat"].allSatisfy { payload[$0] == nil || seconds(payload[$0]) != nil }
    }

    /// The claim's value, or `nil` when it is not a JSON number in ``range``.
    static func seconds(_ claim: ManagementJSON?) -> Double? {
        guard let value = claim?.numberValue, range.contains(value) else { return nil }
        return value
    }
}

extension ManagementJSON {
    var numberValue: Double? {
        switch self {
        case .int(let value): return Double(value)
        case .number(let value): return value
        default: return nil
        }
    }

    /// This value as a list of strings, when it is an array holding nothing else.
    var stringArray: [String]? {
        guard case .array(let values) = self else { return nil }
        let strings = values.compactMap(\.stringValue)
        return strings.count == values.count ? strings : nil
    }
}

extension UmaRptPermission {
    /// The entries of a `permissions` claim, or `nil` unless the claim is an array in which every
    /// entry is well-formed (§10.1 rule 14). An `exp` fraction is rounded down.
    static func list(from claim: ManagementJSON) -> [UmaRptPermission]? {
        guard case .array(let entries) = claim else { return nil }
        let parsed = entries.compactMap { entry -> UmaRptPermission? in
            guard let resourceID = entry["resource_id"]?.stringValue, UUID(uuidString: resourceID) != nil,
                  let scopes = entry["resource_scopes"]?.stringArray,
                  let exp = NumericDate.seconds(entry["exp"])
            else { return nil }
            return UmaRptPermission(resourceID: resourceID, resourceScopes: scopes, exp: Int(exp))
        }
        return parsed.count == entries.count ? parsed : nil
    }

    /// Whether this entry lists `action` on `resource`, the two UUIDs compared as values.
    func covers(action: String, resource: String) -> Bool {
        UUID(uuidString: resource) == UUID(uuidString: resourceID) && resourceScopes.contains { $0.isSameBytes(as: action) }
    }
}
