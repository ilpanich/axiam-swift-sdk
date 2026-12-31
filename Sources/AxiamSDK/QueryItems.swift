import Foundation

extension URLComponents {
    /// Appends `items` to the query, keeping what is already there as it is written, less every
    /// parameter named in `replacing`.
    ///
    /// Foundation leaves a `+` in a query item as it is, and a server reads it as a space, so it is
    /// sent as `%2B`. Every query this SDK writes goes through here.
    mutating func appendQueryItems(_ items: [URLQueryItem], replacing: Set<String> = []) {
        var added = URLComponents()
        added.queryItems = items
        let kept = (percentEncodedQuery ?? "").split(separator: "&").map(String.init).filter { pair in
            let name = String(pair.prefix { $0 != "=" })
            return !replacing.contains(name.removingPercentEncoding ?? name)
        }
        let encoded = (added.percentEncodedQuery ?? "").replacingOccurrences(of: "+", with: "%2B")
        let parts = kept + (encoded.isEmpty ? [] : [encoded])
        percentEncodedQuery = parts.isEmpty ? nil : parts.joined(separator: "&")
    }
}
