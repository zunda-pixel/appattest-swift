/// Reads the fixed-width timestamps of certificates and receipts as Unix milliseconds.
struct Timestamp {
  /// Years 0 to 9999, so that adding an allowance to a time in this range cannot overflow.
  static let range: ClosedRange<Int64> = -62_167_219_200_000...253_402_300_799_999

  private var rest: ArraySlice<UInt8>

  /// `YYMMDDHHMMSSZ`, the form that RFC 5280 requires. 50 to 99 are in the 20th century.
  static func utcTime(_ bytes: ArraySlice<UInt8>) throws -> Int64 {
    var reader = Timestamp(rest: bytes)
    let year = try reader.number(2)
    return try reader.compact(year: year < 50 ? 2000 + year : 1900 + year)
  }

  /// `YYYYMMDDHHMMSSZ`, the form that RFC 5280 requires.
  static func generalizedTime(_ bytes: ArraySlice<UInt8>) throws -> Int64 {
    var reader = Timestamp(rest: bytes)
    return try reader.compact(year: reader.number(4))
  }

  /// `YYYY-MM-DDTHH:MM:SS.mmmZ`
  static func receiptTime(_ bytes: ArraySlice<UInt8>) throws -> Int64 {
    var reader = Timestamp(rest: bytes)
    let year = try reader.number(4)
    try reader.literal("-")
    let month = try reader.number(2)
    try reader.literal("-")
    let day = try reader.number(2)
    try reader.literal("T")
    let hour = try reader.number(2)
    try reader.literal(":")
    let minute = try reader.number(2)
    try reader.literal(":")
    let second = try reader.number(2)
    try reader.literal(".")
    let millisecond = try reader.number(3)
    try reader.end()
    return try milliseconds(year, month, day, hour, minute, second) + millisecond
  }

  private mutating func compact(year: Int64) throws -> Int64 {
    let month = try number(2)
    let day = try number(2)
    let hour = try number(2)
    let minute = try number(2)
    let second = try number(2)
    try end()
    return try Self.milliseconds(year, month, day, hour, minute, second)
  }

  private mutating func number(_ digitCount: Int) throws -> Int64 {
    var value: Int64 = 0
    for _ in 0..<digitCount {
      guard let byte = rest.popFirst(), byte >= 0x30, byte <= 0x39 else { throw Rejection.time }
      value = value * 10 + Int64(byte - 0x30)
    }
    return value
  }

  private mutating func literal(_ character: Unicode.Scalar) throws {
    try require(rest.popFirst() == UInt8(ascii: character), .time)
  }

  private mutating func end() throws {
    try literal("Z")
    try require(rest.isEmpty, .time)
  }

  private static func milliseconds(
    _ year: Int64,
    _ month: Int64,
    _ day: Int64,
    _ hour: Int64,
    _ minute: Int64,
    _ second: Int64
  ) throws -> Int64 {
    let isLeapYear = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
    let monthLength: Int64 =
      switch month {
      case 2: isLeapYear ? 29 : 28
      case 4, 6, 9, 11: 30
      default: 31
      }
    try require(
      (1...12).contains(month) && (1...monthLength).contains(day)
        && hour < 24 && minute < 60 && second < 60,
      .time
    )
    // Count years from March, so that a leap day is the last day of its year.
    let marchYear = month > 2 ? year : year - 1
    let marchMonth = (month + 9) % 12
    // The offset of 400 years keeps the divisions positive for January of year 0.
    let y = marchYear + 400
    let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * marchMonth + 2) / 5 + day - 1
    let daysUntil1970 = Int64(719_468 + 146_097)
    return ((((days - daysUntil1970) * 24 + hour) * 60 + minute) * 60 + second) * 1000
  }
}
