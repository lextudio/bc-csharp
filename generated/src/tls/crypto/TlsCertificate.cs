namespace Org.BouncyCastle.Tls.Crypto;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using SignatureAlgorithm = Org.BouncyCastle.Tls.SignatureAlgorithm;
using SignatureScheme = Org.BouncyCastle.Tls.SignatureScheme;

/// <summary>Interface providing the functional representation of a single X.509 certificate.</summary>
public partial interface ITlsCertificate {
	/// <summary>Return an encryptor based on the public key in this certificate.</summary>
	/// <param name="tlsCertificateRole"><see cref="TlsCertificateRole"/></param>
	/// <returns>a TlsEncryptor based on this certificate's public key.</returns>
	ITlsEncryptor CreateEncryptor(int tlsCertificateRole);

	/// <param name="signatureAlgorithm"><see cref="SignatureAlgorithm"/></param>
	ITlsVerifier CreateVerifier(short signatureAlgorithm);

	/// <param name="signatureScheme"><see cref="SignatureScheme"/></param>
	ITls13Verifier CreateVerifier(int signatureScheme);

	byte[] Encoded { get; }

	byte[] GetExtension(DerObjectIdentifier extensionOID);

	BigInteger SerialNumber { get; }

	/// <returns>the OID of this certificate's 'signatureAlgorithm', as a String.</returns>
	string SigAlgOid { get; }

	Asn1Encodable SigAlgParams { get; }

	/// <value><see cref="SignatureAlgorithm"/></value>
	short LegacySignatureAlgorithm { get; }

	/// <param name="signatureAlgorithm"><see cref="SignatureAlgorithm"/></param>
	/// <returns>true if (and only if) this certificate can be used to verify the given signature algorithm.</returns>
	bool SupportsSignatureAlgorithm(short signatureAlgorithm);

	bool SupportsSignatureAlgorithmCA(short signatureAlgorithm);

	/// <param name="tlsCertificateRole"><see cref="TlsCertificateRole"/></param>
	ITlsCertificate CheckUsageInRole(int tlsCertificateRole);
}
