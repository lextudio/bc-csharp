namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using AnssiObjectIdentifiers = Org.BouncyCastle.Asn1.Anssi.AnssiObjectIdentifiers;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using EdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.EdECObjectIdentifiers;
using GMObjectIdentifiers = Org.BouncyCastle.Asn1.GM.GMObjectIdentifiers;
using Integers = Org.BouncyCastle.Utilities.Integers;
using PkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers;
using SecObjectIdentifiers = Org.BouncyCastle.Asn1.Sec.SecObjectIdentifiers;
using TeleTrusTObjectIdentifiers = Org.BouncyCastle.Asn1.TeleTrust.TeleTrusTObjectIdentifiers;
using X9ObjectIdentifiers = Org.BouncyCastle.Asn1.X9.X9ObjectIdentifiers;

/*
 * The C509 Public Key Algorithms Registry, Section 8.15 of
 * draft-ietf-cose-cbor-encoded-cert-21. Each registered CBOR int value stands for a
 * complete X.509 AlgorithmIdentifier, including its parameters (for the elliptic
 * curve entries the named curve is part of the parameters), so conversion in either
 * direction is an exact table lookup.
 */
public sealed partial class C509PublicKeyAlgorithm {
	/* rsaEncryption (1.2.840.113549.1.1.1); subjectPublicKey encoded as in Section 3.2.1. */
	public const int RSA = 0;

	/* id-ecPublicKey (1.2.840.10045.2.1) on secp256r1; subjectPublicKey encoded as in Section 3.2.1. */
	public const int EC_SECP256R1 = 1;

	/* id-ecPublicKey (1.2.840.10045.2.1) on secp384r1. */
	public const int EC_SECP384R1 = 2;

	/* id-ecPublicKey (1.2.840.10045.2.1) on secp521r1. */
	public const int EC_SECP521R1 = 3;

	/* id-ecPublicKey (1.2.840.10045.2.1) on sm2p256v1. */
	public const int EC_SM2P256V1 = 6;

	/* id-X25519 (1.3.101.110). */
	public const int X25519 = 8;

	/* id-X448 (1.3.101.111). */
	public const int X448 = 9;

	/* id-Ed25519 (1.3.101.112). */
	public const int ED25519 = 12;

	/* id-Ed448 (1.3.101.113). */
	public const int ED448 = 13;

	/* id-ecPublicKey (1.2.840.10045.2.1) on brainpoolP256r1. */
	public const int EC_BRAINPOOLP256R1 = 24;

	/* id-ecPublicKey (1.2.840.10045.2.1) on brainpoolP384r1. */
	public const int EC_BRAINPOOLP384R1 = 25;

	/* id-ecPublicKey (1.2.840.10045.2.1) on brainpoolP512r1. */
	public const int EC_BRAINPOOLP512R1 = 26;

	/* id-ecPublicKey (1.2.840.10045.2.1) on FRP256v1. */
	public const int EC_FRP256V1 = 27;

	private static readonly Map<int?, AlgorithmIdentifier> codeToAlgorithm;

	private static readonly Map<AlgorithmIdentifier, int?> algorithmToCode;

	private static readonly Map<int?, DerObjectIdentifier> codeToCurve;

	private static void Register(int code, AlgorithmIdentifier algorithm) {
		int? boxed = Integers.ValueOf(code);
		if (codeToAlgorithm.Put(boxed, algorithm) != null || algorithmToCode.Put(algorithm, boxed) != null) {
			throw new System.InvalidOperationException("duplicate registry entry: " + code);
		}
	}

	private static void RegisterEC(int code, DerObjectIdentifier namedCurve) {
		Register(code, new AlgorithmIdentifier(X9ObjectIdentifiers.IdECPublicKey, namedCurve));
		codeToCurve.Put(Integers.ValueOf(code), namedCurve);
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
	 * Return true if the value identifies an id-ecPublicKey algorithm carrying a
	 * Weierstrass form point, to which the point compression of Section 3.2.1 applies.
	 */
	public static bool IsWeierstrassPoint(int value) {
		return codeToCurve.ContainsKey(Integers.ValueOf(value));
	}

	/*
	 * Return the named curve object identifier for a Weierstrass form entry, or null
	 * for any other value.
	 */
	public static DerObjectIdentifier GetCurveOID(int value) {
		return codeToCurve.Get(Integers.ValueOf(value));
	}

	private C509PublicKeyAlgorithm() {
	}

	static C509PublicKeyAlgorithm() {
		codeToAlgorithm = new HashMap<int?, AlgorithmIdentifier>();
		algorithmToCode = new HashMap<AlgorithmIdentifier, int?>();
		codeToCurve = new HashMap<int?, DerObjectIdentifier>();
		{
			Register(RSA, new AlgorithmIdentifier(PkcsObjectIdentifiers.RsaEncryption, DerNull.Instance));
			RegisterEC(EC_SECP256R1, SecObjectIdentifiers.SecP256r1);
			RegisterEC(EC_SECP384R1, SecObjectIdentifiers.SecP384r1);
			RegisterEC(EC_SECP521R1, SecObjectIdentifiers.SecP521r1);
			RegisterEC(EC_SM2P256V1, GMObjectIdentifiers.sm2p256v1);
			Register(X25519, new AlgorithmIdentifier(EdECObjectIdentifiers.id_X25519));
			Register(X448, new AlgorithmIdentifier(EdECObjectIdentifiers.id_X448));
			Register(ED25519, new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed25519));
			Register(ED448, new AlgorithmIdentifier(EdECObjectIdentifiers.id_Ed448));
			RegisterEC(EC_BRAINPOOLP256R1, TeleTrusTObjectIdentifiers.BrainpoolP256R1);
			RegisterEC(EC_BRAINPOOLP384R1, TeleTrusTObjectIdentifiers.BrainpoolP384R1);
			RegisterEC(EC_BRAINPOOLP512R1, TeleTrusTObjectIdentifiers.BrainpoolP512R1);
			RegisterEC(EC_FRP256V1, AnssiObjectIdentifiers.FRP256v1);
		}
	}
}
