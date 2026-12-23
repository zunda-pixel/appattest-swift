import Foundation
import Testing

@_spi(Testing) @testable import AppAttest

/// The sample attestation object from Apple's attestation object validation guide, produced by
/// an iOS 27 device and therefore carrying the App Attest authenticator extensions.
///
/// https://developer.apple.com/documentation/devicecheck/attestation-object-validation-guide
private let appleSampleAttestation = """
  o2NmbXRvYXBwbGUtYXBwYXR0ZXN0Z2F0dFN0bXSiY3g1Y4JZBCEwggQdMIIDo6ADAgECAgYBnbE/C04wCgYIKoZIzj\
  0EAwIwTzEjMCEGA1UEAwwaQXBwbGUgQXBwIEF0dGVzdGF0aW9uIENBIDExEzARBgNVBAoMCkFwcGxlIEluYy4xEzAR\
  BgNVBAgMCkNhbGlmb3JuaWEwHhcNMjYwNDIwMTgxMzEyWhcNMjYwNDIzMTgxMzEyWjCBkTFJMEcGA1UEAwxAY2UwND\
  k4ZjU4NDgzZmJiNGRhMGQ3YjJjNjNhNWE1MzhmNTUyZDRhZGNiOWE0ZmE5MTYxOTVjNDk2MTNlNjU1ZDEaMBgGA1UE\
  CwwRQUFBIENlcnRpZmljYXRpb24xEzARBgNVBAoMCkFwcGxlIEluYy4xEzARBgNVBAgMCkNhbGlmb3JuaWEwWTATBg\
  cqhkjOPQIBBggqhkjOPQMBBwNCAARDMlRKzzI9t3REPKrzOfVufpXHJPrCwUJZ82XiRFZQsrX7KFvPVJvLYFlEEudo\
  KiQn7q2p+1Lf7QsasX7Qn6m9o4ICJjCCAiIwDAYDVR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCBPAwFAYDVR0lBA0wCw\
  YJKoZIhvdjZAQYMHoGCSqGSIb3Y2QIBQRtMGukAwIBCr+JMAMCAQC/iTEDAgEAv4kyAwIBAL+JMwMCAQC/iTQeBBwx\
  MjM0NTY3ODkwLmNvbS5leGFtcGxlLm15YXBwv4k2AwIBBL+JNwMCAQC/iTkDAgEAv4k6AwIBAL+JOwMCAQCqAwIBAD\
  CB4AYJKoZIhvdjZAgHBIHSMIHPv4p4BgQEMjcuML+IUAMCAQK/inkJBAcxLjAuMjE2v4p7CQQHMjRBMzI1Yr+KfAYE\
  BDI3LjC/in0GBAQyNy4wv4p+AwIBAL+KfwMCAQC/iwADAgEAv4sBAwIBAL+LAgMCAQC/iwMDAgEAv4sEAwIBAb+LBQ\
  MCAQC/iwoQBA4yNC4xLjMyNS4wLjIsML+LCxAEDjI0LjEuMzI1LjAuMiwwv4sMEAQOMjQuMS4zMjUuMC4yLDC/iAIK\
  BAhpcGhvbmVvc7+IBQoECEludGVybmFsMDMGCSqGSIb3Y2QIAgQmMCShIgQgh7fQbZOkKU5G8BHma2zEAPC6sgcpl2\
  xhlYC0KuYL/24wWAYJKoZIhvdjZAgGBEswSaNHBEUwQwwCMTEwPTAKDANva2ShAwEB/zAJDAJvYaEDAQH/MAsMBG9z\
  Z26hAwEB/zALDARvZGVsoQMBAf8wCgwDb2NroQMBAf8wCgYIKoZIzj0EAwIDaAAwZQIwIbzHaPbRKcm2sa4JvDWyTX\
  40yz9U2byxFxTho+HIM0HeYwF3HLyA3Nrqv3WDy/UdAjEApOoxL7zeQV0yhvasPe31+c1ZYuEDxEU6rDrheFcVMRZe\
  pvV10+hFxgIWVMSpQu09WQJHMIICQzCCAcigAwIBAgIQCbrF4bxAGtnUU5W8OBoIVDAKBggqhkjOPQQDAzBSMSYwJA\
  YDVQQDDB1BcHBsZSBBcHAgQXR0ZXN0YXRpb24gUm9vdCBDQTETMBEGA1UECgwKQXBwbGUgSW5jLjETMBEGA1UECAwK\
  Q2FsaWZvcm5pYTAeFw0yMDAzMTgxODM5NTVaFw0zMDAzMTMwMDAwMDBaME8xIzAhBgNVBAMMGkFwcGxlIEFwcCBBdH\
  Rlc3RhdGlvbiBDQSAxMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9ybmlhMHYwEAYHKoZIzj0C\
  AQYFK4EEACIDYgAErls3oHdNebI1j0Dn0fImJvHCX+8XgC3qs4JqWYdP+NKtFSV4mqJmBBkSSLY8uWcGnpjTY71eNw\
  +/oI4ynoBzqYXndG6jWaL2bynbMq9FXiEWWNVnr54mfrJhTcIaZs6Zo2YwZDASBgNVHRMBAf8ECDAGAQH/AgEAMB8G\
  A1UdIwQYMBaAFKyREFMzvb5oQf+nDKnl+url5YqhMB0GA1UdDgQWBBQ+410cBBmpybQx+IR01uHhV3LjmzAOBgNVHQ\
  8BAf8EBAMCAQYwCgYIKoZIzj0EAwMDaQAwZgIxALu+iI1zjQUCz7z9Zm0JV1A1vNaHLD+EMEkmKe3R+RToeZkcmui1\
  rvjTqFQz97YNBgIxAKs47dDMge0ApFLDukT5k2NlU/7MKX8utN+fXr5aSsq2mVxLgg35BDhveAe7WJQ5t2dyZWNlaX\
  B0WQ+JMIAGCSqGSIb3DQEHAqCAMIACAQExDzANBglghkgBZQMEAgEFADCABgkqhkiG9w0BBwGggCSABIID6DGCBUEw\
  JAIBAgIBAQQcMTIzNDU2Nzg5MC5jb20uZXhhbXBsZS5teWFwcDCCBCsCAQMCAQEEggQhMIIEHTCCA6OgAwIBAgIGAZ\
  2xPwtOMAoGCCqGSM49BAMCME8xIzAhBgNVBAMMGkFwcGxlIEFwcCBBdHRlc3RhdGlvbiBDQSAxMRMwEQYDVQQKDApB\
  cHBsZSBJbmMuMRMwEQYDVQQIDApDYWxpZm9ybmlhMB4XDTI2MDQyMDE4MTMxMloXDTI2MDQyMzE4MTMxMlowgZExST\
  BHBgNVBAMMQGNlMDQ5OGY1ODQ4M2ZiYjRkYTBkN2IyYzYzYTVhNTM4ZjU1MmQ0YWRjYjlhNGZhOTE2MTk1YzQ5NjEz\
  ZTY1NWQxGjAYBgNVBAsMEUFBQSBDZXJ0aWZpY2F0aW9uMRMwEQYDVQQKDApBcHBsZSBJbmMuMRMwEQYDVQQIDApDYW\
  xpZm9ybmlhMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEQzJUSs8yPbd0RDyq8zn1bn6VxyT6wsFCWfNl4kRWULK1\
  +yhbz1Sby2BZRBLnaCokJ+6tqftS3+0LGrF+0J+pvaOCAiYwggIiMAwGA1UdEwEB/wQCMAAwDgYDVR0PAQH/BAQDAg\
  TwMBQGA1UdJQQNMAsGCSqGSIb3Y2QEGDB6BgkqhkiG92NkCAUEbTBrpAMCAQq/iTADAgEAv4kxAwIBAL+JMgMCAQC/\
  iTMDAgEAv4k0HgQcMTIzNDU2Nzg5MC5jb20uZXhhbXBsZS5teWFwcL+JNgMCAQS/iTcDAgEAv4k5AwIBAL+JOgMCAQ\
  C/iTsDAgEAqgMCAQAwgeAGCSqGSIb3Y2QIBwSB0jCBz7+KeAYEBDI3LjC/iFADAgECv4p5CQQHMS4wLjIxNr+KewkE\
  BzI0QTMyNWK/inwGBAQyNy4wv4p9BgQEMjcuML+KfgMCAQC/in8DAgEAv4sAAwIBAL+LAQMCAQC/iwIDAgEAv4sDAw\
  IBAL+LBAMCAQG/iwUDAgEAv4sKEAQOMjQuMS4zMjUuMC4yLDC/iwsQBA4yNC4xLjMyNS4wLjIsML+LDBAEDjI0LjEu\
  MzI1LjAuMiwwv4gCCgQIaXBob25lb3O/iAUKBAhJbnRlcm5hbDAzBgkqhkiG92NkCAIEJjAkoSIEIIe30G2TpClORv\
  AR5mtsxADwurIHKZdsYZWAtCrmC/9uMFgGCSqGSIb3Y2QIBgRLMEmjRwRFMEMMAjExMD0wCgwDb2tkoQMBAf8wCQwC\
  b2GhAwEB/zALDARvc2duoQMBAf8wCwwEb2RlbKEDAQH/MAoMA29ja6EDAQH/MAoGCCoEggFdhkjOPQQDAgNoADBlAj\
  AhvMdo9tEpybaxrgm8NbJNfjTLP1TZvLEXFOGj4cgzQd5jAXccvIDc2uq/dYPL9R0CMQCk6jEvvN5BXTKG9qw97fX5\
  zVli4QPERTqsOuF4VxUxFl6m9XXT6EXGAhZUxKlC7T0wIAIBBAIBAQQYZXhhbXBsZV9zZXJ2ZXJfY2hhbGxlbmdlMG\
  ACAQUCAQEEWHJia3RNcTg5bXZEcFJDSy84bGNQaGRMNGRXUXo5T1hJd0hHZGU1eFFmU3VJS3NOM09qT1dGOHUrdjBV\
  QTRxOHZqQ1JnRUVKVGxjOUJ3aUl6TlNOT0hRPT0wDgIBBgIBAQQGQVRURVNUMBICAQcCAQEECnByb2R1Y3Rpb24wIA\
  IBDAIBAQQYMjAyNi0wNC0yMVQxODoxMzoxMi4xNTNaMCACARUCAQEEGDIwMjYtMDctMjBUMTg6MTM6MTIuMTUzWgAA\
  AAAAAKCAMIIDrjCCA1SgAwIBAgIQZgI4gAAUJvddiw4VLF9uQzAKBggqhkjOPQQDAjB8MTAwLgYDVQQDDCdBcHBsZS\
  BBcHBsaWNhdGlvbiBJbnRlZ3JhdGlvbiBDQSA1IC0gRzExJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0\
  aG9yaXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzAeFw0yNjAxMjAyMDIxMDlaFw0yNzAyMTgxOD\
  U4MzlaMFoxNjA0BgNVBAMMLUFwcGxpY2F0aW9uIEF0dGVzdGF0aW9uIEZyYXVkIFJlY2VpcHQgU2lnbmluZzETMBEG\
  A1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQ7GK7OxRmtilNRtE\
  BEtKMDmVe0zb1bhR/gGm/t4o3vsPqww2oCpB9EbgBtWA5WimeAiQfzSICRQ4sgzqpMndxWo4IB2DCCAdQwDAYDVR0T\
  AQH/BAIwADAfBgNVHSMEGDAWgBTZF/5LZ5A4S5L0287VV4AUC489yTBDBggrBgEFBQcBAQQ3MDUwMwYIKwYBBQUHMA\
  GGJ2h0dHA6Ly9vY3NwLmFwcGxlLmNvbS9vY3NwMDMtYWFpY2E1ZzEwMTCCARwGA1UdIASCARMwggEPMIIBCwYJKoZI\
  hvdjZAUBMIH9MIHDBggrBgEFBQcCAjCBtgyBs1JlbGlhbmNlIG9uIHRoaXMgY2VydGlmaWNhdGUgYnkgYW55IHBhcn\
  R5IGFzc3VtZXMgYWNjZXB0YW5jZSBvZiB0aGUgdGhlbiBhcHBsaWNhYmxlIHN0YW5kYXJkIHRlcm1zIGFuZCBjb25k\
  aXRpb25zIG9mIHVzZSwgY2VydGlmaWNhdGUgcG9saWN5IGFuZCBjZXJ0aWZpY2F0aW9uIHByYWN0aWNlIHN0YXRlbW\
  VudHMuMDUGCCsGAQUFBwIBFilodHRwOi8vd3d3LmFwcGxlLmNvbS9jZXJ0aWZpY2F0ZWF1dGhvcml0eTAdBgNVHQ4E\
  FgQUNFWJcHRgDiLSumfPpVtpwiPxyigwDgYDVR0PAQH/BAQDAgeAMA8GCSqGSIb3Y2QMDwQCBQAwCgYIKoZIzj0EAw\
  IDSAAwRQIgHGeXuYJF0dbccgS3mwI8r/h78u/4k33XIMReiuRlwusCIQD8yFmEzsmhLMKGqdSSdv3w0vYl3HX8fPiH\
  RWl75h6qtDCCAvkwggJ/oAMCAQICEFb7g9Qr/43DN5kjtVqubr0wCgYIKoZIzj0EAwMwZzEbMBkGA1UEAwwSQXBwbG\
  UgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcml0eTETMBEGA1UECgwKQXBw\
  bGUgSW5jLjELMAkGA1UEBhMCVVMwHhcNMTkwMzIyMTc1MzMzWhcNMzQwMzIyMDAwMDAwWjB8MTAwLgYDVQQDDCdBcH\
  BsZSBBcHBsaWNhdGlvbiBJbnRlZ3JhdGlvbiBDQSA1IC0gRzExJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24g\
  QXV0aG9yaXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQswCQYDVQQGEwJVUzBZMBMGByqGSM49AgEGCCqGSM49AwEHA0\
  IABJLOY719hrGrKAo7HOGv+wSUgJGs9jHfpssoNW9ES+Eh5VfdEo2NuoJ8lb5J+r4zyq7NBBnxL0Ml+vS+s8uDfrqj\
  gfcwgfQwDwYDVR0TAQH/BAUwAwEB/zAfBgNVHSMEGDAWgBS7sN6hWDOImqSKmd6+veuv2sskqzBGBggrBgEFBQcBAQ\
  Q6MDgwNgYIKwYBBQUHMAGGKmh0dHA6Ly9vY3NwLmFwcGxlLmNvbS9vY3NwMDMtYXBwbGVyb290Y2FnMzA3BgNVHR8E\
  MDAuMCygKqAohiZodHRwOi8vY3JsLmFwcGxlLmNvbS9hcHBsZXJvb3RjYWczLmNybDAdBgNVHQ4EFgQU2Rf+S2eQOE\
  uS9NvO1VeAFAuPPckwDgYDVR0PAQH/BAQDAgEGMBAGCiqGSIb3Y2QGAgMEAgUAMAoGCCqGSM49BAMDA2gAMGUCMQCN\
  b6afoeDk7FtOc4qSfz14U5iP9NofWB7DdUr+OKhMKoMaGqoNpmRt4bmT6NFVTO0CMGc7LLTh6DcHd8vV7HaoGjpVOz\
  81asjF5pKw4WG+gElp5F8rqWzhEQKqzGHZOLdzSjCCAkMwggHJoAMCAQICCC3F/IjSxUuVMAoGCCqGSM49BAMDMGcx\
  GzAZBgNVBAMMEkFwcGxlIFJvb3QgQ0EgLSBHMzEmMCQGA1UECwwdQXBwbGUgQ2VydGlmaWNhdGlvbiBBdXRob3JpdH\
  kxEzARBgNVBAoMCkFwcGxlIEluYy4xCzAJBgNVBAYTAlVTMB4XDTE0MDQzMDE4MTkwNloXDTM5MDQzMDE4MTkwNlow\
  ZzEbMBkGA1UEAwwSQXBwbGUgUm9vdCBDQSAtIEczMSYwJAYDVQQLDB1BcHBsZSBDZXJ0aWZpY2F0aW9uIEF1dGhvcm\
  l0eTETMBEGA1UECgwKQXBwbGUgSW5jLjELMAkGA1UEBhMCVVMwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAASY6S89QHKk\
  7ZMicoETHN0QlfHFo05x3BQW2Q7lpgUqd2R7X04407scRLV/9R+2MmJdyemEW08wTxFaAP1YWAyl9Q8sTQdHE3Xal5\
  eXbzFc7SudeyA72LlU2V6ZpDpRCjGjQjBAMB0GA1UdDgQWBBS7sN6hWDOImqSKmd6+veuv2sskqzAPBgNVHRMBAf8E\
  BTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAwNoADBlAjEAg+nBxBZeGl00GNnt7/RsDgBGS7jfskYRxQ\
  /95nqMoaZrzsID1Jz1k8Z0uGrfqiMVAjBtZooQytQN1E/NjUM+tIpjpTNu423aF7dkH8hTJvmIYnQ5Cxdby1GoDOgY\
  A+eisigAADGB/TCB+gIBATCBkDB8MTAwLgYDVQQDDCdBcHBsZSBBcHBsaWNhdGlvbiBJbnRlZ3JhdGlvbiBDQSA1IC\
  0gRzExJjAkBgNVBAsMHUFwcGxlIENlcnRpZmljYXRpb24gQXV0aG9yaXR5MRMwEQYDVQQKDApBcHBsZSBJbmMuMQsw\
  CQYDVQQGEwJVUwIQZgI4gAAUJvddiw4VLF9uQzANBglghkgBZQMEAgEFADAKBggqhkjOPQQDAgRHMEUCIFp+GIuJm5\
  vqJhLtDX40gGP90KJtLoPyzcLEuKHYMr9zAiEAgPafgwU16p2N6GvCC3Gj4BAb66R38+IP+Arn3QYbD9QAAAAAAABo\
  YXV0aERhdGFY4vRGbWj5HrbBBiDLfmPHKDJEaF7h1kZ7VBYOdTFyBX8DQAAAAABhcHBhdHRlc3QAAAAAAAAAACDOBJ\
  j1hIP7tNoNeyxjpaU49VLUrcuaT6kWGVxJYT5lXaUBAgMmIAEhWCBDMlRKzzI9t3REPKrzOfVufpXHJPrCwUJZ82Xi\
  RFZQsiJYILX7KFvPVJvLYFlEEudoKiQn7q2p+1Lf7QsasX7Qn6m9ondhcHBsZV9idW5kbGVfdmVyc2lvbl8wMWExeB\
  xhcHBsZV92YWxpZGF0aW9uX2NhdGVnb3J5XzAxRAEAAAA=
  """

/// Attestation authenticator data captured from a device running iOS 27.0 (24A435).
///
/// Unlike Apple's documented sample, this build sets the `ED` flag, so the two fixtures
/// together cover both spellings.
private let ios27AttestationAuthenticatorData = """
  /3PQmDDZvKc1qrflz10gRrcebJM0xpafxRfN6ujU13/AAAAAAGFwcGF0dGVzdGRldmVsb3AAIEAAk2q9eHprerZmvx9Q\
  YVNe/TzH8t2tosuYiIs414s1pQECAyYgASFYIESVZHRrpydBHQg0wy/OjBC3Q2tSVZCfSQ3q3wrTI2kzIlggwd0u/mQp\
  FQPijjFgX59bwG1WeRsULAb0CGuE6EgKtgKid2FwcGxlX2J1bmRsZV92ZXJzaW9uXzAxYTF4HGFwcGxlX3ZhbGlkYXRp\
  b25fY2F0ZWdvcnlfMDFEAwAAAA==
  """

/// Assertion authenticator data from the same iOS 27.0 capture.
private let ios27AssertionAuthenticatorData = """
  /3PQmDDZvKc1qrflz10gRrcebJM0xpafxRfN6ujU13/AAAAAAaJ3YXBwbGVfYnVuZGxlX3ZlcnNpb25fMDFhMXgcYXBw\
  bGVfdmFsaWRhdGlvbl9jYXRlZ29yeV8wMUQDAAAA
  """

@Suite struct AppleSampleTests {
  /// When Apple created the receipt: 2026-04-21T18:13:12.153Z. The certificates have expired since.
  private let creationTime: Int64 = 1_776_795_192_153
  private let appID = "1234567890.com.example.myapp"
  private let keyID = decode("zgSY9YSD+7TaDXssY6WlOPVS1K3Lmk+pFhlcSWE+ZV0=")
  private let cryptography = SwiftCrypto()

  private let object: AttestationObject
  private let leaf: Certificate

  init() throws {
    object = try AttestationObject(decode(appleSampleAttestation))
    leaf = try Certificate(object.leaf)
  }

  private func verifyChain(at now: Int64) async throws {
    try await CertificateChain(
      leaf: leaf,
      intermediate: Certificate(object.intermediate),
      root: Certificate(TrustAnchors.apple.attestation[...])
    ).verify(at: now, using: cryptography)
  }

  private func verifyReceipt(
    _ receipt: [UInt8]? = nil,
    appID: String? = nil,
    publicKey: [UInt8]? = nil,
    at now: Int64
  ) async throws {
    var stage = InvalidAttestation.Stage.receiptFormat
    try await Receipt(
      appID: Array((appID ?? self.appID).utf8),
      publicKey: publicKey ?? leaf.publicKey.point
    ).verify(
      receipt?[...] ?? object.receipt,
      root: Certificate(TrustAnchors.apple.receipt[...]),
      at: now,
      using: cryptography,
      stage: &stage
    )
  }

  /// SHA-256 of the files at https://www.apple.com/certificateauthority/
  @Test func rootsMatchApplesFiles() {
    #expect(
      hex(sha256(TrustAnchors.apple.attestation))
        == "1cb9823ba28ba6ad2d33a006941de2ae4f513ef1d4e831b9f7e0fa7b6242c932"
    )
    #expect(
      hex(sha256(TrustAnchors.apple.receipt))
        == "63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179"
    )
  }

  @Test func verifiesTheChain() async throws {
    try await verifyChain(at: creationTime)
    let expired = await rejection { try await verifyChain(at: 1_782_000_000_000) }
    #expect(expired == "certificateValidity")
  }

  @Test func matchesTheKeyID() {
    #expect(sha256(leaf.publicKey.point) == keyID)
  }

  @Test func readsTheNonce() throws {
    // The guide appends the challenge itself instead of its hash, unlike what it describes.
    let nonce = sha256(object.authenticatorData + Array("example_server_challenge".utf8))
    #expect(try leaf.appAttestNonce().elementsEqual(nonce))
  }

  @Test func verifiesTheReceipt() async throws {
    try await verifyReceipt(at: creationTime)
    try await verifyReceipt(at: creationTime + 300_000)
  }

  /// CMS allows BER for the unsigned structures, and Apple could use it for more of them.
  @Test func verifiesTheReceiptWithMoreBER() async throws {
    let receipt = Array(object.receipt)
    // The structures around these two have indefinite lengths, so replacing them needs no other
    // change.
    let digests = Array(receipt[20..<37])
    let signers = Array(receipt.dropLast(6).suffix(256))
    #expect(digests.starts(with: [0x31, 0x0f, 0x30, 0x0d]))
    #expect(signers.starts(with: [0x31, 0x81, 0xfd, 0x30, 0x81, 0xfa]))
    let signer = Array(signers.dropFirst(3))

    let digestsInBER = indefinite(0x31, Array(digests.dropFirst(2)))
    let signerInBER = indefinite(0x30, Array(signer.dropFirst(3)))
    for (digests, signers) in [
      (digestsInBER, signers), (digests, indefinite(0x31, signer)),
      (digests, tlv(0x31, signerInBER)), (digestsInBER, indefinite(0x31, signerInBER)),
    ] {
      let encoded =
        receipt[..<20] + digests + receipt[37...].dropLast(262) + signers
        + receipt.suffix(6)
      #expect(Array(encoded) != receipt)
      try await verifyReceipt(Array(encoded), at: creationTime)
    }
  }

  @Test func rejectsTheReceiptForOtherInput() async throws {
    let late = await rejection { try await verifyReceipt(at: creationTime + 300_001) }
    #expect(late == "receiptCreationTime")
    let otherApp = await rejection { try await verifyReceipt(appID: "other", at: creationTime) }
    #expect(otherApp == "receiptAppID")
    let otherKey = await rejection {
      try await verifyReceipt(publicKey: changedLast(leaf.publicKey.point), at: creationTime)
    }
    #expect(otherKey == "receiptPublicKey")

    var receipt = Array(object.receipt)
    let range = try #require(receipt.firstRange(of: Array("ATTEST".utf8)))
    receipt[range.lowerBound] ^= 1
    let changed = await rejection { try await verifyReceipt(receipt, at: creationTime) }
    #expect(changed == "receiptSignature")
  }

  /// The app in the sample came with the operating system, which neither environment allows.
  @Test func rejectsTheCategoryOfTheSample() async {
    let verifier = AppAttest(appID: appID, environment: .production, cryptography: cryptography)
    var stage = InvalidAttestation.Stage.format
    let actual = await rejection {
      _ = try await verifier.attestation(
        decode(appleSampleAttestation),
        keyID: keyID,
        clientData: Array("example_server_challenge".utf8),
        now: creationTime,
        stage: &stage
      )
    }
    #expect(actual == "validationCategory")
    #expect(stage == .extensions)
  }

  @Test func readsAuthenticatorDataFromADevice() throws {
    let attestation = decode(ios27AttestationAuthenticatorData)
    let relyingPartyID = Array(attestation.prefix(32))
    let credential = try AttestedCredential(
      AuthenticatorData(attestation[...], relyingPartyID: relyingPartyID, flags: [0xc0]),
      environment: .development
    )
    let attested = try AuthenticatorExtensions(
      credential.extensionData,
      environment: .development
    )
    #expect(attested.validationCategory == .development)
    #expect(attested.bundleVersion == "1")
    #expect(sha256(credential.publicKey)[...] == credential.id)

    let assertion = try AuthenticatorData(
      decode(ios27AssertionAuthenticatorData)[...],
      relyingPartyID: relyingPartyID,
      flags: [0xc0]
    )
    #expect(assertion.counter == 1)
    let extensions = try AuthenticatorExtensions(assertion.rest, environment: .development)
    #expect(extensions == attested)
  }
}

private func decode(_ base64: String) -> [UInt8] {
  Array(Data(base64Encoded: base64)!)
}

private func hex(_ bytes: [UInt8]) -> String {
  bytes.map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined()
}
