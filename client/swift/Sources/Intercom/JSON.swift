import Foundation

public enum IntercomError: Error, Sendable {
    case invalidProtocol(String)
    case untrustedGateway
    case awaitingApproval
    case unavailable(acceptanceUnconfirmed: Bool)
    case rejected(code: String, message: String, acceptance: String)
    case storage(String)
}

/// Protocol 4 has only safe integer number fields. This deliberately rejects
/// fractional JSON instead of approximating ECMAScript number serialization.
public indirect enum JSON: Sendable {
    case null, bool(Bool), integer(Int64), string(String), array([JSON]), object([(String, JSON)])
    public static func obj(_ values: [String: JSON]) -> JSON { .object(values.map { ($0.key, $0.value) }) }
    public subscript(_ key: String) -> JSON? {
        guard case .object(let pairs) = self else { return nil }
        return pairs.first { Array($0.0.utf8) == Array(key.utf8) }?.1
    }
    public var string: String? { if case .string(let s) = self { return s }; return nil }
    public var integer: Int64? { if case .integer(let n) = self { return n }; return nil }
    public var bool: Bool? { if case .bool(let b) = self { return b }; return nil }
    public var array: [JSON]? { if case .array(let a) = self { return a }; return nil }
    public func requireString(_ key: String) throws -> String {
        guard let value = self[key]?.string else { throw IntercomError.invalidProtocol("Expected string: \(key)") }; return value
    }
    public func requireInteger(_ key: String) throws -> Int64 {
        guard let value = self[key]?.integer else { throw IntercomError.invalidProtocol("Expected integer: \(key)") }; return value
    }
    public func without(_ key: String) -> JSON {
        guard case .object(let pairs) = self else { return self }
        return .object(pairs.filter { $0.0 != key })
    }
    public func setting(_ key: String, _ value: JSON) -> JSON {
        guard case .object(let pairs) = self else { return self }
        return .object(pairs.filter { $0.0 != key } + [(key, value)])
    }
    public func fields(_ allowed: Set<String>) throws {
        guard case .object(let pairs) = self, pairs.allSatisfy({ allowed.contains($0.0) }) else { throw IntercomError.invalidProtocol("Unknown object field") }
    }
    public func canonicalData() throws -> Data {
        func quote(_ s: String) -> String {
            var out = "\""
            for scalar in s.unicodeScalars {
                switch scalar.value {
                case 8: out += "\\b"; case 9: out += "\\t"; case 10: out += "\\n"; case 12: out += "\\f"; case 13: out += "\\r"
                case 34: out += "\\\""; case 92: out += "\\\\"
                case 0...31: out += String(format: "\\u%04x", scalar.value)
                default: out.unicodeScalars.append(scalar)
                }
            }
            return out + "\""
        }
        func encode(_ value: JSON, _ depth: Int) throws -> String {
            guard depth <= 32 else { throw IntercomError.invalidProtocol("JSON depth limit") }
            switch value {
            case .null: return "null"
            case .bool(let b): return b ? "true" : "false"
            case .integer(let n):
                guard (-9007199254740991...9007199254740991).contains(n) else { throw IntercomError.invalidProtocol("Unsafe JSON integer") }
                return String(n)
            case .string(let s): return quote(s)
            case .array(let a): return "[" + (try a.map { try encode($0, depth + 1) }).joined(separator: ",") + "]"
            case .object(let pairs):
                guard Set(pairs.map { Data($0.0.utf8) }).count == pairs.count else { throw IntercomError.invalidProtocol("Duplicate JSON property") }
                let sorted = pairs.sorted { $0.0.utf16.lexicographicallyPrecedes($1.0.utf16) }
                return "{" + (try sorted.map { quote($0.0) + ":" + (try encode($0.1, depth + 1)) }).joined(separator: ",") + "}"
            }
        }
        return Data(try encode(self, 0).utf8)
    }
    public static func parse(_ data: Data, maxBytes: Int = 12 * 1024 * 1024) throws -> JSON {
        guard data.count <= maxBytes, String(data: data, encoding: .utf8) != nil else { throw IntercomError.invalidProtocol("Invalid/oversized UTF-8") }
        var parser = Parser(bytes: Array(data))
        let result = try parser.value(0); parser.space()
        guard parser.index == parser.bytes.count else { throw IntercomError.invalidProtocol("Trailing JSON") }
        return result
    }
}

private struct Parser {
    let bytes: [UInt8]; var index = 0
    mutating func space() { while index < bytes.count && [9,10,13,32].contains(bytes[index]) { index += 1 } }
    mutating func take(_ byte: UInt8) -> Bool { if index < bytes.count && bytes[index] == byte { index += 1; return true }; return false }
    mutating func string() throws -> String {
        let start = index
        guard take(34) else { throw IntercomError.invalidProtocol("Expected JSON string") }
        while index < bytes.count {
            let b = bytes[index]; index += 1
            if b == 92 { index += 1; continue }
            if b == 34 {
                let raw = Data(bytes[start..<index])
                guard let result = try JSONSerialization.jsonObject(with: raw, options: .fragmentsAllowed) as? String else { throw IntercomError.invalidProtocol("Invalid JSON string") }
                return result
            }
        }
        throw IntercomError.invalidProtocol("Unterminated JSON string")
    }
    mutating func value(_ depth: Int) throws -> JSON {
        guard depth <= 32 else { throw IntercomError.invalidProtocol("JSON depth limit") }
        space()
        guard index < bytes.count else { throw IntercomError.invalidProtocol("Unexpected end of JSON") }
        if bytes[index] == 34 { return .string(try string()) }
        if take(123) {
            var pairs: [(String, JSON)] = []; var keys = Set<Data>(); space()
            if take(125) { return .object(pairs) }
            while true {
                space(); let key = try string()
                guard keys.insert(Data(key.utf8)).inserted else { throw IntercomError.invalidProtocol("Duplicate JSON key") }
                space(); guard take(58) else { throw IntercomError.invalidProtocol("Expected colon") }
                pairs.append((key, try value(depth + 1))); space()
                if take(125) { return .object(pairs) }
                guard take(44) else { throw IntercomError.invalidProtocol("Expected comma") }
            }
        }
        if take(91) {
            var values: [JSON] = []; space()
            if take(93) { return .array(values) }
            while true {
                values.append(try value(depth + 1)); space()
                if take(93) { return .array(values) }
                guard take(44) else { throw IntercomError.invalidProtocol("Expected comma") }
            }
        }
        for (token, result) in [("true", JSON.bool(true)), ("false", .bool(false)), ("null", .null)] {
            let literal = Array(token.utf8)
            if bytes[index...].starts(with: literal) { index += literal.count; return result }
        }
        let start = index
        while index < bytes.count && Array("-+0123456789.eE".utf8).contains(bytes[index]) { index += 1 }
        let token = String(decoding: bytes[start..<index], as: UTF8.self)
        guard token.range(of: #"^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$"#, options: .regularExpression) != nil,
            let number = Double(token), number.isFinite, number.rounded() == number, abs(number) <= 9007199254740991 else {
            throw IntercomError.invalidProtocol("Invalid/nonintegral protocol number")
        }
        return .integer(Int64(number))
    }
}
