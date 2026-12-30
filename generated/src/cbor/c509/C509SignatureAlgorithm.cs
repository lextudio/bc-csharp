namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using EdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.EdECObjectIdentifiers;
using GMObjectIdentifiers = Org.BouncyCastle.Asn1.GM.GMObjectIdentifiers;
using IanaObjectIdentifiers = Org.BouncyCastle.Asn1.Iana.IanaObjectIdentifiers;
using Integers = Org.BouncyCastle.Utilities.Integers;
using NistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.NistObjectIdentifiers;
using PkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers;
using RsassapsSparams = Org.BouncyCastle.Asn1.Pkcs.RsassapsSparams;
using X509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.X509ObjectIdentifiers;
using X9ObjectIdentifiers = Org.BouncyCastle.Asn1.X9.X9ObjectIdentifiers;

/*
 * The C509 Signature Algorithms Registry, Section 8.14 of
 * draft-ietf-cose-cbor-encoded-cert-21. Each registered CBOR int value stands for a
 * complete X.509 AlgorithmIdentifier, including its parameters, so conversion in
 * either direction is an exact table lookup.
 */
public sealed partial class C509SignatureAlgorithm {
	/* RSASSA-PKCS1-v1_5 with SHA-1 (1.2.840.113549.1.1.5). */
	public const int RSASSA_PKCS1_V15_WITH_SHA1 = -256;

	/* ECDSA with SHA-1 (1.2.840.10045.4.1). */
	public const int ECDSA_WITH_SHA1 = -255;

	/* ECDSA with SHA-256 (1.2.840.10045.4.3.2). */
	public const int ECDSA_WITH_SHA256 = 0;

	/* ECDSA with SHA-384 (1.2.840.10045.4.3.3). */
	public const int ECDSA_WITH_SHA384 = 1;

	/* ECDSA with SHA-512 (1.2.840.10045.4.3.4). */
	public const int ECDSA_WITH_SHA512 = 2;

	/* ECDSA with SHAKE128 (1.3.6.1.5.5.7.6.32). */
	public const int ECDSA_WITH_SHAKE128 = 3;

	/* ECDSA with SHAKE256 (1.3.6.1.5.5.7.6.33). */
	public const int ECDSA_WITH_SHAKE256 = 4;

	/* Unsigned (1.3.6.1.5.5.7.6.36). */
	public const int UNSIGNED = 5;

	/* SM2 with SM3 (1.2.156.10197.1.501). */
	public const int SM2_WITH_SM3 = 8;

	/* Ed25519 (1.3.101.112). */
	public const int ED25519 = 12;

	/* Ed448 (1.3.101.113). */
	public const int ED448 = 13;

	/* RFC 6955 proof-of-possession with SHA-256 and HMAC-SHA256 (1.3.6.1.5.5.7.6.26). */
	public const int ECDH_POP_SHA256_HMAC_SHA256 = 14;

	/* RFC 6955 proof-of-possession with SHA-384 and HMAC-SHA384 (1.3.6.1.5.5.7.6.27). */
	public const int ECDH_POP_SHA384_HMAC_SHA384 = 15;

	/* RFC 6955 proof-of-possession with SHA-512 and HMAC-SHA512 (1.3.6.1.5.5.7.6.28). */
	public const int ECDH_POP_SHA512_HMAC_SHA512 = 16;

	/* RSASSA-PKCS1-v1_5 with SHA-256 (1.2.840.113549.1.1.11). */
	public const int RSASSA_PKCS1_V15_WITH_SHA256 = 23;

	/* RSASSA-PKCS1-v1_5 with SHA-384 (1.2.840.113549.1.1.12). */
	public const int RSASSA_PKCS1_V15_WITH_SHA384 = 24;

	/* RSASSA-PKCS1-v1_5 with SHA-512 (1.2.840.113549.1.1.13). */
	public const int RSASSA_PKCS1_V15_WITH_SHA512 = 25;

	/* RSASSA-PSS with SHA-256, MGF-1 with SHA-256 and a 32 octet salt (1.2.840.113549.1.1.10). */
	public const int RSASSA_PSS_WITH_SHA256 = 26;

	/* RSASSA-PSS with SHA-384, MGF-1 with SHA-384 and a 48 octet salt (1.2.840.113549.1.1.10). */
	public const int RSASSA_PSS_WITH_SHA384 = 27;

	/* RSASSA-PSS with SHA-512, MGF-1 with SHA-512 and a 64 octet salt (1.2.840.113549.1.1.10). */
	public const int RSASSA_PSS_WITH_SHA512 = 28;

	/* RSASSA-PSS with SHAKE128 (1.3.6.1.5.5.7.6.30). */
	public const int RSASSA_PSS_WITH_SHAKE128 = 29;

	/* RSASSA-PSS with SHAKE256 (1.3.6.1.5.5.7.6.31). */
	public const int RSASSA_PSS_WITH_SHAKE256 = 30;

	private static readonly Map<int?, AlgorithmIdentifier> codeToAlgorithm;

	private static readonly Map<AlgorithmIdentifier, int?> algorithmToCode;

	private static void Register(int code, AlgorithmIdentifier algorithm) {
		int? boxed = Integers.ValueOf(code);
		if (codeToAlgorithm.Put(boxed, algorithm) != null || algorithmToCode.Put(algorithm, boxed) != null) {
			throw new System.InvalidOperationException("duplicate registry entry: " + code);
		}
	}

	private static void RegisterV15(int code, DerObjectIdentifier sigOid) {
		Register(code, new AlgorithmIdentifier(sigOid, DerNull.Instance));
	}

	private static void RegisterPSS(int code, DerObjectIdentifier digestOid, int saltLength) {
		AlgorithmIdentifier digest = new AlgorithmIdentifier(digestOid, DerNull.Instance);
		Register(code, new AlgorithmIdentifier(PkcsObjectIdentifiers.IdRsassaPss, new RsassapsSparams(digest, new AlgorithmIdentifier(PkcsObjectIdentifiers.IdMgf1, digest), new DerInteger(saltLength), RsassapsSparams.DEFAULT_TRAILER_FIELD)));
	}

	/*
	 * Return the AlgorithmIdentifier a registered value stands for, or null if the
	 * value is not registered.
	 */
	public static AlgorithmIdentifier GetAlgorithmIdentifier(int value) {
		return codeToAlgorithm.Get(Integers.ValueOf(value));
	}

	/*
	 * Return the registered value for an AlgorithmIdentifier, matching its complete
	 * encoding including parameters, or null if it is not registered.
	 */
	public static int? GetValue(AlgorithmIdentifier algorithm) {
		return algorithmToCode.Get(algorithm);
	}

	/*
	 * Return true if the value identifies an algorithm whose signature value is an
	 * ECDSA style pair of integers, encoded in C509 as a fixed width r || s byte
	 * string in the manner of Section 2.1 of RFC 9053 (see Section 3.2.2 of the
	 * draft). This covers the ECDSA values and SM2 with SM3.
	 */
	public static bool IsEcdsaFormat(int value) {
		switch (value) {
		case ECDSA_WITH_SHA1:
		case ECDSA_WITH_SHA256:
		case ECDSA_WITH_SHA384:
		case ECDSA_WITH_SHA512:
		case ECDSA_WITH_SHAKE128:
		case ECDSA_WITH_SHAKE256:
		case SM2_WITH_SM3:
			return true;
		default:
			return false;
		}
	}

	/*
	 * Return true if the registry value is one of the RFC 6955 proof-of-possession
	 * algorithms (values 14 to 16), whose signature value has the DhSigStatic syntax
	 * of Section 4.2 rather than being a signature.
	 */
	public static bool IsDhSigStaticFormat(int value) {
		switch (value) {
		case ECDH_POP_SHA256_HMAC_SHA256:
		case ECDH_POP_SHA384_HMAC_SHA384:
		case ECDH_POP_SHA512_HMAC_SHA512:
			return true;
		default:
			return false;
		}
	}

	private C509SignatureAlgorithm() {
	}

	static C509SignatureAlgorithm() {
		codeToAlgorithm = new HashMap<int?, AlgorithmIdentifier>();
		algorithmToCode = new HashMap<AlgorithmIdentifier, int?>();
		{
			RegisterV15(RSASSA_PKCS1_V15_WITH_SHA1, PkcsObjectIdentifiers.Sha1WithRsaEncryption);
			Register(ECDSA_WITH_SHA1, new AlgorithmIdentifier(X9ObjectIdentifiers.ECDsaWithSha1));
			Register(ECDSA_WITH_SHA256, new AlgorithmIdentifier(X9ObjectIdentifiers.ECDsaWithSha256));
			Register(ECDSA_WITH_SHA384, new AlgorithmIdentifier(X9ObjectIdentifiers.ECDsaWithSha384));
			Register(ECDSA_WITH_SHA512, new AlgorithmIdentifier(X9ObjectIdentifiers.ECDsaWithSha512));
			Register(ECDSA_WITH_SHAKE128, new AlgorithmIdentifier(X509ObjectIdentifiers.id_ecdsa_with_shake128));
			Register(ECDSA_WITH_SHAKE256, new AlgorithmIdentifier(X509ObjectIdentifiers.id_ecdsa_with_shake256));
			Register(UNSIGNED, new AlgorithmIdentifier(IanaObjectIdentifiers.id_alg_unsigned));
			Register(SM2_WITH_SM3, new AlgorithmIdentifier(GMObjectIdentifiers.sm2sign_with_sm3));
			Register(ED25519, new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519));
			Register(ED448, new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed448));
			Register(ECDH_POP_SHA256_HMAC_SHA256, new AlgorithmIdentifier(X509ObjectIdentifiers.pkix_algorithms.Branch("26")));
			Register(ECDH_POP_SHA384_HMAC_SHA384, new AlgorithmIdentifier(X509ObjectIdentifiers.pkix_algorithms.Branch("27")));
			Register(ECDH_POP_SHA512_HMAC_SHA512, new AlgorithmIdentifier(X509ObjectIdentifiers.pkix_algorithms.Branch("28")));
			RegisterV15(RSASSA_PKCS1_V15_WITH_SHA256, PkcsObjectIdentifiers.Sha256WithRsaEncryption);
			RegisterV15(RSASSA_PKCS1_V15_WITH_SHA384, PkcsObjectIdentifiers.Sha384WithRsaEncryption);
			RegisterV15(RSASSA_PKCS1_V15_WITH_SHA512, PkcsObjectIdentifiers.Sha512WithRsaEncryption);
			RegisterPSS(RSASSA_PSS_WITH_SHA256, NistObjectIdentifiers.IdSha256, 32);
			RegisterPSS(RSASSA_PSS_WITH_SHA384, NistObjectIdentifiers.IdSha384, 48);
			RegisterPSS(RSASSA_PSS_WITH_SHA512, NistObjectIdentifiers.IdSha512, 64);
			Register(RSASSA_PSS_WITH_SHAKE128, new AlgorithmIdentifier(X509ObjectIdentifiers.id_RSASSA_PSS_SHAKE128));
			Register(RSASSA_PSS_WITH_SHAKE256, new AlgorithmIdentifier(X509ObjectIdentifiers.id_RSASSA_PSS_SHAKE256));
		}
	}
}
