import Foundation
import SwiftASN1

func tlv(_ tag: UInt8, _ parts: [UInt8]...) -> [UInt8] {
  let content = parts.flatMap { $0 }
  return [tag] + length(content.count) + content
}

/// BER with an indefinite length.
func indefinite(_ tag: UInt8, _ parts: [UInt8]...) -> [UInt8] {
  [tag, 0x80] + parts.flatMap { $0 } + [0, 0]
}

private func length(_ count: Int) -> [UInt8] {
  switch count {
  case ..<0x80: [UInt8(count)]
  case ..<0x100: [0x81, UInt8(count)]
  default: [0x82, UInt8(count >> 8), UInt8(count & 0xff)]
  }
}

func sequence(_ parts: [UInt8]...) -> [UInt8] { tlv(0x30, parts.flatMap { $0 }) }
func octets(_ bytes: [UInt8]) -> [UInt8] { tlv(0x04, bytes) }
func integer(_ value: Int) -> [UInt8] { encoded(value) }
func oid(_ value: ASN1ObjectIdentifier) -> [UInt8] { encoded(value) }
func setOf(_ elements: [[UInt8]]) -> [UInt8] {
  tlv(0x31, elements.sorted { $0.lexicographicallyPrecedes($1) }.flatMap { $0 })
}

private func encoded(_ value: some DERSerializable) -> [UInt8] {
  var serializer = DER.Serializer()
  try! serializer.serialize(value)
  return serializer.serializedBytes
}

enum CBORItem {
  static func integer(_ value: Int) -> [UInt8] {
    value < 0 ? head(1, -1 - value) : head(0, value)
  }
  static func bytes(_ value: [UInt8]) -> [UInt8] { head(2, value.count) + value }
  static func text(_ value: String) -> [UInt8] { head(3, value.utf8.count) + Array(value.utf8) }
  static func array(_ items: [[UInt8]]) -> [UInt8] { head(4, items.count) + items.flatMap { $0 } }
  static func map(_ entries: [([UInt8], [UInt8])]) -> [UInt8] {
    head(5, entries.count) + entries.flatMap { $0.0 + $0.1 }
  }

  private static func head(_ major: UInt8, _ value: Int) -> [UInt8] {
    let major = major << 5
    return switch value {
    case ..<24: [major | UInt8(value)]
    case ..<0x100: [major | 24, UInt8(value)]
    default: [major | 25, UInt8(value >> 8), UInt8(value & 0xff)]
    }
  }
}

func utcTime(_ milliseconds: Int64) -> [UInt8] {
  tlv(0x17, Array(format(milliseconds, "yyMMddHHmmss'Z'").utf8))
}

func receiptTime(_ milliseconds: Int64) -> [UInt8] {
  Array(format(milliseconds, "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").utf8)
}

private func format(_ milliseconds: Int64, _ pattern: String) -> String {
  let formatter = DateFormatter()
  formatter.locale = Locale(identifier: "en_US_POSIX")
  formatter.timeZone = TimeZone(identifier: "UTC")
  formatter.dateFormat = pattern
  return formatter.string(from: Date(timeIntervalSince1970: Double(milliseconds) / 1000))
}
