/// The exact check that failed. Only tests use it, to show that the intended one did. Servers get the
/// coarser `InvalidAttestation.Stage` and `InvalidAssertion.Stage`.
enum Rejection: Error {
  case size
  case time
  case cbor
  case attestationFormat

  case authenticatorDataSize
  case relyingPartyID
  case flags
  case counter
  case aaguid
  case credentialID
  case coseKey
  case extensions
  case validationCategory

  case certificateVersion
  case certificateAlgorithm
  case certificateKey
  case certificateExtensions
  case certificateValidity
  case certificateAuthority
  case certificateUsage
  case certificateIssuer
  case certificateSignature

  case publicKey
  case keyID
  case nonceExtension
  case nonce

  case signedData
  case signerCertificate
  case receiptIssuer
  case signedAttributes
  case receiptSignature
  case receiptAttributes
  case receiptAppID
  case receiptType
  case receiptCreationTime
  case receiptPublicKey

  case signatureFormat
  case signature
}

func require(_ condition: Bool, _ rejection: Rejection) throws(Rejection) {
  if !condition { throw rejection }
}
