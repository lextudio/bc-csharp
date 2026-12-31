namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IEdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.IEdECObjectIdentifiers;
using IGMObjectIdentifiers = Org.BouncyCastle.Asn1.GM.IGMObjectIdentifiers;
using IIanaObjectIdentifiers = Org.BouncyCastle.Asn1.Iana.IIanaObjectIdentifiers;
using Integers = Org.BouncyCastle.Utilities.Integers;
using INistObjectIdentifiers = Org.BouncyCastle.Asn1.Nist.INistObjectIdentifiers;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using RsassapsSparams = Org.BouncyCastle.Asn1.Pkcs.RsassapsSparams;
using IX509ObjectIdentifiers = Org.BouncyCastle.Asn1.X509.IX509ObjectIdentifiers;
using IX9ObjectIdentifiers = Org.BouncyCastle.Asn1.X9.IX9ObjectIdentifiers;

/// <summary>
/// The C509 Signature Algorithms Registry, Section 8.14 of
/// draft-ietf-cose-cbor-encoded-cert-21. Each registered CBOR int value stands for a
/// complete X.509 AlgorithmIdentifier, including its parameters, so conversion in
/// either direction is an exact table lookup.
/// </summary>
public sealed partial class C509SignatureAlgorithm {
	/// <summary>RSASSA-PKCS1-v1_5 with SHA-1 (1.2.840.113549.1.1.5).</summary>
	public const int RsassaPkcs1V15WithSha1 = -256;

	/// <summary>ECDSA with SHA-1 (1.2.840.10045.4.1).</summary>
	public const int EcdsaWithSha1 = -255;

	/// <summary>ECDSA with SHA-256 (1.2.840.10045.4.3.2).</summary>
	public const int EcdsaWithSha256 = 0;

	/// <summary>ECDSA with SHA-384 (1.2.840.10045.4.3.3).</summary>
	public const int EcdsaWithSha384 = 1;

	/// <summary>ECDSA with SHA-512 (1.2.840.10045.4.3.4).</summary>
	public const int EcdsaWithSha512 = 2;

	/// <summary>ECDSA with SHAKE128 (1.3.6.1.5.5.7.6.32).</summary>
	public const int EcdsaWithShake128 = 3;

	/// <summary>ECDSA with SHAKE256 (1.3.6.1.5.5.7.6.33).</summary>
	public const int EcdsaWithShake256 = 4;

	/// <summary>Unsigned (1.3.6.1.5.5.7.6.36).</summary>
	public const int Unsigned = 5;

	/// <summary>SM2 with SM3 (1.2.156.10197.1.501).</summary>
	public const int Sm2WithSm3 = 8;

	/// <summary>Ed25519 (1.3.101.112).</summary>
	public const int Ed25519 = 12;

	/// <summary>Ed448 (1.3.101.113).</summary>
	public const int Ed448 = 13;

	/// <summary>RFC 6955 proof-of-possession with SHA-256 and HMAC-SHA256 (1.3.6.1.5.5.7.6.26).</summary>
	public const int EcdhPopSha256HmacSha256 = 14;

	/// <summary>RFC 6955 proof-of-possession with SHA-384 and HMAC-SHA384 (1.3.6.1.5.5.7.6.27).</summary>
	public const int EcdhPopSha384HmacSha384 = 15;

	/// <summary>RFC 6955 proof-of-possession with SHA-512 and HMAC-SHA512 (1.3.6.1.5.5.7.6.28).</summary>
	public const int EcdhPopSha512HmacSha512 = 16;

	/// <summary>RSASSA-PKCS1-v1_5 with SHA-256 (1.2.840.113549.1.1.11).</summary>
	public const int RsassaPkcs1V15WithSha256 = 23;

	/// <summary>RSASSA-PKCS1-v1_5 with SHA-384 (1.2.840.113549.1.1.12).</summary>
	public const int RsassaPkcs1V15WithSha384 = 24;

	/// <summary>RSASSA-PKCS1-v1_5 with SHA-512 (1.2.840.113549.1.1.13).</summary>
	public const int RsassaPkcs1V15WithSha512 = 25;

	/// <summary>RSASSA-PSS with SHA-256, MGF-1 with SHA-256 and a 32 octet salt (1.2.840.113549.1.1.10).</summary>
	public const int RsassaPssWithSha256 = 26;

	/// <summary>RSASSA-PSS with SHA-384, MGF-1 with SHA-384 and a 48 octet salt (1.2.840.113549.1.1.10).</summary>
	public const int RsassaPssWithSha384 = 27;

	/// <summary>RSASSA-PSS with SHA-512, MGF-1 with SHA-512 and a 64 octet salt (1.2.840.113549.1.1.10).</summary>
	public const int RsassaPssWithSha512 = 28;

	/// <summary>RSASSA-PSS with SHAKE128 (1.3.6.1.5.5.7.6.30).</summary>
	public const int RsassaPssWithShake128 = 29;

	/// <summary>RSASSA-PSS with SHAKE256 (1.3.6.1.5.5.7.6.31).</summary>
	public const int RsassaPssWithShake256 = 30;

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
		Register(code, new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdRsassaPss, new RsassapsSparams(digest, new AlgorithmIdentifier(IPkcsObjectIdentifiers.IdMgf1, digest), new DerInteger(saltLength), RsassapsSparams.DefaultTrailerField)));
	}

	/// <summary>
	/// Return the AlgorithmIdentifier a registered value stands for, or null if the
	/// value is not registered.
	/// </summary>
	public static AlgorithmIdentifier GetAlgorithmIdentifier(int value) {
		return codeToAlgorithm.Get(Integers.ValueOf(value));
	}

	/// <summary>
	/// Return the registered value for an AlgorithmIdentifier, matching its complete
	/// encoding including parameters, or null if it is not registered.
	/// </summary>
	public static int? GetValue(AlgorithmIdentifier algorithm) {
		return algorithmToCode.Get(algorithm);
	}

	/// <summary>
	/// Return true if the value identifies an algorithm whose signature value is an
	/// ECDSA style pair of integers, encoded in C509 as a fixed width r || s byte
	/// string in the manner of Section 2.1 of RFC 9053 (see Section 3.2.2 of the
	/// draft). This covers the ECDSA values and SM2 with SM3.
	/// </summary>
	public static bool IsEcdsaFormat(int value) {
		switch (value) {
		case EcdsaWithSha1:
		case EcdsaWithSha256:
		case EcdsaWithSha384:
		case EcdsaWithSha512:
		case EcdsaWithShake128:
		case EcdsaWithShake256:
		case Sm2WithSm3:
			return true;
		default:
			return false;
		}
	}

	/// <summary>
	/// Return true if the registry value is one of the RFC 6955 proof-of-possession
	/// algorithms (values 14 to 16), whose signature value has the DhSigStatic syntax
	/// of Section 4.2 rather than being a signature.
	/// </summary>
	public static bool IsDhSigStaticFormat(int value) {
		switch (value) {
		case EcdhPopSha256HmacSha256:
		case EcdhPopSha384HmacSha384:
		case EcdhPopSha512HmacSha512:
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
			RegisterV15(RsassaPkcs1V15WithSha1, IPkcsObjectIdentifiers.Sha1WithRsaEncryption);
			Register(EcdsaWithSha1, new AlgorithmIdentifier(IX9ObjectIdentifiers.ECDsaWithSha1));
			Register(EcdsaWithSha256, new AlgorithmIdentifier(IX9ObjectIdentifiers.ECDsaWithSha256));
			Register(EcdsaWithSha384, new AlgorithmIdentifier(IX9ObjectIdentifiers.ECDsaWithSha384));
			Register(EcdsaWithSha512, new AlgorithmIdentifier(IX9ObjectIdentifiers.ECDsaWithSha512));
			Register(EcdsaWithShake128, new AlgorithmIdentifier(IX509ObjectIdentifiers.id_ecdsa_with_shake128));
			Register(EcdsaWithShake256, new AlgorithmIdentifier(IX509ObjectIdentifiers.id_ecdsa_with_shake256));
			Register(Unsigned, new AlgorithmIdentifier(IIanaObjectIdentifiers.id_alg_unsigned));
			Register(Sm2WithSm3, new AlgorithmIdentifier(IGMObjectIdentifiers.sm2sign_with_sm3));
			Register(Ed25519, new AlgorithmIdentifier(IEdECObjectIdentifiers.id_Ed25519));
			Register(Ed448, new AlgorithmIdentifier(IEdECObjectIdentifiers.id_Ed448));
			Register(EcdhPopSha256HmacSha256, new AlgorithmIdentifier(IX509ObjectIdentifiers.pkix_algorithms.Branch("26")));
			Register(EcdhPopSha384HmacSha384, new AlgorithmIdentifier(IX509ObjectIdentifiers.pkix_algorithms.Branch("27")));
			Register(EcdhPopSha512HmacSha512, new AlgorithmIdentifier(IX509ObjectIdentifiers.pkix_algorithms.Branch("28")));
			RegisterV15(RsassaPkcs1V15WithSha256, IPkcsObjectIdentifiers.Sha256WithRsaEncryption);
			RegisterV15(RsassaPkcs1V15WithSha384, IPkcsObjectIdentifiers.Sha384WithRsaEncryption);
			RegisterV15(RsassaPkcs1V15WithSha512, IPkcsObjectIdentifiers.Sha512WithRsaEncryption);
			RegisterPSS(RsassaPssWithSha256, INistObjectIdentifiers.IdSha256, 32);
			RegisterPSS(RsassaPssWithSha384, INistObjectIdentifiers.IdSha384, 48);
			RegisterPSS(RsassaPssWithSha512, INistObjectIdentifiers.IdSha512, 64);
			Register(RsassaPssWithShake128, new AlgorithmIdentifier(IX509ObjectIdentifiers.id_RSASSA_PSS_SHAKE128));
			Register(RsassaPssWithShake256, new AlgorithmIdentifier(IX509ObjectIdentifiers.id_RSASSA_PSS_SHAKE256));
		}
	}
}
