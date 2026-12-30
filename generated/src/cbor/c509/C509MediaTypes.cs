namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;

/*
 * The media types registered for C509 structures, Section 8.18 of
 * draft-ietf-cose-cbor-encoded-cert-21.
 */
public sealed partial class C509MediaTypes {
	/* A C509Certificate structure. */
	public const string CERTIFICATE = "application/cose-c509-cert+cbor";

	/* A COSE_C509 structure - one certificate or a bag or chain of them. */
	public const string COSE_C509 = "application/cose-c509+cbor";

	/* A C509CertificationRequest structure. */
	public const string CERTIFICATION_REQUEST = "application/cose-c509-pkcs10+cbor";

	/* A C509CertificationRequestTemplate structure. */
	public const string CERTIFICATION_REQUEST_TEMPLATE = "application/cose-c509-crtemplate+cbor";

	/* A C509PrivateKey structure. */
	public const string PRIVATE_KEY = "application/cose-c509-privkey+cbor";

	/* A C509PEM structure. */
	public const string PEM = "application/cose-c509-pem+cbor";

	private C509MediaTypes() {
	}
}
