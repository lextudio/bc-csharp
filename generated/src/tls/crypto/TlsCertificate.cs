namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/*
 * Interface providing the functional representation of a single X.509 certificate.
 */
public partial interface TlsCertificate {
	/*
	 * Return an encryptor based on the public key in this certificate.
	 *
	 * @param tlsCertificateRole
	 *            {@link TlsCertificateRole}
	 * @return a TlsEncryptor based on this certificate's public key.
	 */
	TlsEncryptor CreateEncryptor(int tlsCertificateRole);

	/*
	 * @param signatureAlgorithm
	 *            {@link SignatureAlgorithm}
	 */
	TlsVerifier CreateVerifier(short signatureAlgorithm);

	/*
	 * @param signatureScheme
	 *            {@link SignatureScheme}
	 */
	Tls13Verifier CreateVerifier(int signatureScheme);

	byte[] GetEncoded();

	byte[] GetExtension(DerObjectIdentifier extensionOID);

	BigInteger SerialNumber { get; }

	/*
	 * @return the OID of this certificate's 'signatureAlgorithm', as a String.
	 */
	string SigAlgOid { get; }

	Asn1Encodable GetSigAlgParams();

	/*
	 * @return {@link SignatureAlgorithm}
	 */
	short GetLegacySignatureAlgorithm();

	/*
	 * @param signatureAlgorithm {@link SignatureAlgorithm}
	 * @return true if (and only if) this certificate can be used to verify the given signature algorithm.
	 */
	bool SupportsSignatureAlgorithm(short signatureAlgorithm);

	bool SupportsSignatureAlgorithmCA(short signatureAlgorithm);

	/*
	 * @param tlsCertificateRole
	 *            {@link TlsCertificateRole}
	 */
	TlsCertificate CheckUsageInRole(int tlsCertificateRole);
}
