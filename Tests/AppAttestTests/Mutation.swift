// `EmbeddedTests` links to this file, so it must compile with Embedded Swift.

/// A fixed seed keeps failures reproducible.
struct SeededGenerator: RandomNumberGenerator {
  var state: UInt64 = 20_261_223

  mutating func next() -> UInt64 {
    state &+= 0x9e37_79b9_7f4a_7c15
    var z = state
    z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
    z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
    return z ^ (z >> 31)
  }
}

/// Flips, replaces, removes or inserts bytes at a random place, or cuts the rest off.
func mutated(_ bytes: [UInt8], using generator: inout SeededGenerator) -> [UInt8] {
  var bytes = bytes
  let index = Int.random(in: bytes.indices, using: &generator)
  switch Int.random(in: 0..<6, using: &generator) {
  case 0: bytes[index] ^= 1 << UInt8.random(in: 0..<8, using: &generator)
  case 1:
    let old = bytes[index]
    let extremes: [UInt8] = [0x00, 0x7f, 0x80, 0xff, 0x30, 0x84]
    bytes[index] = extremes[Int.random(in: extremes.indices, using: &generator)]
    if bytes[index] == old { bytes[index] = ~old }
  case 2: bytes.removeSubrange(index...)
  case 3: bytes.remove(at: index)
  case 4: bytes.insert(.random(in: .min ... .max, using: &generator), at: index)
  default:
    for index in index..<min(bytes.count, index + 8) {
      bytes[index] = .random(in: .min ... .max, using: &generator)
    }
  }
  return bytes
}
