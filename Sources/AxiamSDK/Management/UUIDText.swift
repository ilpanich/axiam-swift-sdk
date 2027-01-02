/// §27.4 rule 2: an id in a path is the whole hyphenated `8-4-4-4-12` form, in either case.
/// Nothing is trimmed or repaired.
enum UUIDText {
    static func isHyphenated(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard bytes.count == 36 else { return false }
        return bytes.enumerated().allSatisfy { index, byte in
            switch index {
            case 8, 13, 18, 23: return byte == UInt8(ascii: "-")
            default: return Character(UnicodeScalar(byte)).isHexDigit
            }
        }
    }
}
