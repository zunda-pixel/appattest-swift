public enum AppAttestEnvironment: Sendable, Hashable {
  case production
  case development

  var aaguid: [UInt8] {
    switch self {
    case .production: Array("appattest".utf8) + [0, 0, 0, 0, 0, 0, 0]
    case .development: Array("appattestdevelop".utf8)
    }
  }

  func allows(_ category: ValidationCategory) -> Bool {
    switch self {
    case .production: category == .testFlight || category == .appStore
    case .development: category == .development
    }
  }
}
