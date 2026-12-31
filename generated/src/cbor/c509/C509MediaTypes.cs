namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// The media types registered for C509 structures, Section 8.18 of
/// draft-ietf-cose-cbor-encoded-cert-21.
/// </summary>
public sealed partial class C509MediaTypes {
	/// <summary>A C509Certificate structure.</summary>
	public const string Certificate = "application/cose-c509-cert+cbor";

	/// <summary>A COSE_C509 structure - one certificate or a bag or chain of them.</summary>
	public const string CoseC509 = "application/cose-c509+cbor";

	/// <summary>A C509CertificationRequest structure.</summary>
	public const string CertificationRequest = "application/cose-c509-pkcs10+cbor";

	/// <summary>A C509CertificationRequestTemplate structure.</summary>
	public const string CertificationRequestTemplate = "application/cose-c509-crtemplate+cbor";

	/// <summary>A C509PrivateKey structure.</summary>
	public const string PrivateKey = "application/cose-c509-privkey+cbor";

	/// <summary>A C509PEM structure.</summary>
	public const string Pem = "application/cose-c509-pem+cbor";

	private C509MediaTypes() {
	}
}
