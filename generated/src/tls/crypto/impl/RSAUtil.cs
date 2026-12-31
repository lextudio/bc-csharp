namespace Org.BouncyCastle.Tls.Crypto.Impl;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Null = Org.BouncyCastle.Asn1.Asn1Null;
using CryptoHashAlgorithm = Org.BouncyCastle.Tls.Crypto.CryptoHashAlgorithm;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;
using IAsn1Encoding = Org.BouncyCastle.Asn1.IAsn1Encoding;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using RsassapsSparams = Org.BouncyCastle.Asn1.Pkcs.RsassapsSparams;
using SignatureAlgorithm = Org.BouncyCastle.Tls.SignatureAlgorithm;
using TlsCryptoUtilities = Org.BouncyCastle.Tls.Crypto.TlsCryptoUtilities;
using IX509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.IX509ObjectIdentifiers;

public partial class RsaUtilities {
	private static readonly byte[] RSAPSSParams_256_A;

	private static readonly byte[] RSAPSSParams_384_A;

	private static readonly byte[] RSAPSSParams_512_A;

	private static readonly byte[] RSAPSSParams_256_B;

	private static readonly byte[] RSAPSSParams_384_B;

	private static readonly byte[] RSAPSSParams_512_B;

	public static bool SupportsPkcs1(AlgorithmIdentifier pubKeyAlgID) {
		DerObjectIdentifier oid = pubKeyAlgID.Algorithm;
		return IPkcsObjectIdentifiers.RsaEncryption.Equals(oid) || IX509ObjectIdentifiers.IdEARsa.Equals(oid);
	}

	public static bool SupportsPss_Pss(short signatureAlgorithm, AlgorithmIdentifier pubKeyAlgID) {
		DerObjectIdentifier oid = pubKeyAlgID.Algorithm;
		if (!IPkcsObjectIdentifiers.IdRsassaPss.Equals(oid)) {
			return false;
		}
		/*
		 * TODO ASN.1 NULL shouldn't really be allowed here; it's a workaround for e.g. Oracle JDK
		 * 1.8.0_241, where the X.509 certificate implementation adds the NULL when re-encoding the
		 * original parameters. It appears it was fixed at some later date (OpenJDK 12.0.2 does not
		 * have the issue), but not sure exactly when.
		 */
		Asn1Encodable pssParams = pubKeyAlgID.Parameters;
		if (null == pssParams || pssParams is Asn1Null) {
			switch (signatureAlgorithm) {
			case SignatureAlgorithm.rsa_pss_pss_sha256:
			case SignatureAlgorithm.rsa_pss_pss_sha384:
			case SignatureAlgorithm.rsa_pss_pss_sha512:
				return true;
			default:
				return false;
			}
		}
		byte[] encoded;
		try {
			encoded = pssParams.ToAsn1Object().GetEncoded(IAsn1Encoding.Der);
		}
		catch (System.Exception e) when (!Org.BouncyCastle.Sharpen.Throwables.IsError(e)) {
			return false;
		}
		byte[] expected_A;
		byte[] expected_B;
		switch (signatureAlgorithm) {
		case SignatureAlgorithm.rsa_pss_pss_sha256:
			expected_A = RSAPSSParams_256_A;
			expected_B = RSAPSSParams_256_B;
			break;
		case SignatureAlgorithm.rsa_pss_pss_sha384:
			expected_A = RSAPSSParams_384_A;
			expected_B = RSAPSSParams_384_B;
			break;
		case SignatureAlgorithm.rsa_pss_pss_sha512:
			expected_A = RSAPSSParams_512_A;
			expected_B = RSAPSSParams_512_B;
			break;
		default:
			return false;
		}
		return Arrays.AreEqual(expected_A, encoded) || Arrays.AreEqual(expected_B, encoded);
	}

	public static bool SupportsPss_Rsae(AlgorithmIdentifier pubKeyAlgID) {
		DerObjectIdentifier oid = pubKeyAlgID.Algorithm;
		return IPkcsObjectIdentifiers.RsaEncryption.Equals(oid);
	}

	static RsaUtilities() {
		{
			/*
			 * RFC 4055
			 */
			AlgorithmIdentifier sha256Identifier_A = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha256);
			AlgorithmIdentifier sha384Identifier_A = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha384);
			AlgorithmIdentifier sha512Identifier_A = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha512);
			AlgorithmIdentifier sha256Identifier_B = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha256, DerNull.Instance);
			AlgorithmIdentifier sha384Identifier_B = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha384, DerNull.Instance);
			AlgorithmIdentifier sha512Identifier_B = new AlgorithmIdentifier(INistObjectIdentifiers.IdSha512, DerNull.Instance);
			AlgorithmIdentifier mgf1SHA256Identifier_A = new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdMgf1, sha256Identifier_A);
			AlgorithmIdentifier mgf1SHA384Identifier_A = new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdMgf1, sha384Identifier_A);
			AlgorithmIdentifier mgf1SHA512Identifier_A = new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdMgf1, sha512Identifier_A);
			AlgorithmIdentifier mgf1SHA256Identifier_B = new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdMgf1, sha256Identifier_B);
			AlgorithmIdentifier mgf1SHA384Identifier_B = new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdMgf1, sha384Identifier_B);
			AlgorithmIdentifier mgf1SHA512Identifier_B = new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdMgf1, sha512Identifier_B);
			DerInteger sha256Size = DerInteger.ValueOf(TlsCryptoUtilities.GetHashOutputSize(CryptoHashAlgorithm.sha256));
			DerInteger sha384Size = DerInteger.ValueOf(TlsCryptoUtilities.GetHashOutputSize(CryptoHashAlgorithm.sha384));
			DerInteger sha512Size = DerInteger.ValueOf(TlsCryptoUtilities.GetHashOutputSize(CryptoHashAlgorithm.sha512));
			DerInteger trailerField = RsassapsSparams.DefaultTrailerField;
			try {
				RSAPSSParams_256_A = (new RsassapsSparams(sha256Identifier_A, mgf1SHA256Identifier_A, sha256Size, trailerField)).GetEncoded(IAsn1Encoding.Der);
				RSAPSSParams_384_A = (new RsassapsSparams(sha384Identifier_A, mgf1SHA384Identifier_A, sha384Size, trailerField)).GetEncoded(IAsn1Encoding.Der);
				RSAPSSParams_512_A = (new RsassapsSparams(sha512Identifier_A, mgf1SHA512Identifier_A, sha512Size, trailerField)).GetEncoded(IAsn1Encoding.Der);
				RSAPSSParams_256_B = (new RsassapsSparams(sha256Identifier_B, mgf1SHA256Identifier_B, sha256Size, trailerField)).GetEncoded(IAsn1Encoding.Der);
				RSAPSSParams_384_B = (new RsassapsSparams(sha384Identifier_B, mgf1SHA384Identifier_B, sha384Size, trailerField)).GetEncoded(IAsn1Encoding.Der);
				RSAPSSParams_512_B = (new RsassapsSparams(sha512Identifier_B, mgf1SHA512Identifier_B, sha512Size, trailerField)).GetEncoded(IAsn1Encoding.Der);
			}
			catch (System.IO.IOException e) {
				throw Exceptions.IllegalStateException(e.Message, e);
			}
		}
	}
}
