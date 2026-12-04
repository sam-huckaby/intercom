import XCTest
@testable import Intercom

final class CodecTests: XCTestCase {
    func testStrictJSON() throws {
        XCTAssertEqual(String(data: try JSON.parse(Data(#"{"z":1,"a":2}"#.utf8)).canonicalData(), encoding: .utf8), #"{"a":2,"z":1}"#)
        for invalid in [#"{"a":1,"a":2}"#, #""\ud800""#, "[1,]", #"{"n":0.1}"#] {
            XCTAssertThrowsError(try JSON.parse(Data(invalid.utf8)))
        }
    }
    func testSignatureContexts() throws {
        let key = WireCrypto.SigningKey(), value: JSON = .obj(["x":.integer(1)])
        let sig = try key.sign(context: "request", body: value)
        XCTAssertTrue(WireCrypto.verify(key: key.publicKey, data: try JSON.array([.string("request"),value]).canonicalData(), signature: sig))
        XCTAssertFalse(WireCrypto.verify(key: key.publicKey, data: try JSON.array([.string("response"),value]).canonicalData(), signature: sig))
    }
}
