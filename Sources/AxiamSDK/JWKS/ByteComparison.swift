/// Names out of a token or a request are compared byte for byte. Swift's `==` on `String` is
/// canonical equivalence, under which two different byte sequences are one name.
extension String {
    func isSameBytes(as other: String) -> Bool { utf8.elementsEqual(other.utf8) }
}

extension Sequence where Element == String {
    /// Whether one of `others` is, byte for byte, one of these.
    func sharesBytes(with others: [String]) -> Bool {
        contains { mine in others.contains { mine.isSameBytes(as: $0) } }
    }
}
