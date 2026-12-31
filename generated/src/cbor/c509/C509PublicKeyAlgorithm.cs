namespace Org.BouncyCastle.Cbor.C509;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using IAnssiObjectIdentifiers = Org.BouncyCastle.Asn1.Anssi.IAnssiObjectIdentifiers;
using DerNull = Org.BouncyCastle.Asn1.DerNull;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IEdECObjectIdentifiers = Org.BouncyCastle.Asn1.EdEC.IEdECObjectIdentifiers;
using IGMObjectIdentifiers = Org.BouncyCastle.Asn1.GM.IGMObjectIdentifiers;
using Integers = Org.BouncyCastle.Utilities.Integers;
using IPkcsObjectIdentifiers = Org.BouncyCastle.Asn1.Pkcs.IPkcsObjectIdentifiers;
using ISecObjectIdentifiers = Org.BouncyCastle.Asn1.Sec.ISecObjectIdentifiers;
using ITeleTrusTObjectIdentifiers = Org.BouncyCastle.Asn1.TeleTrust.ITeleTrusTObjectIdentifiers;
using IX9ObjectIdentifiers = Org.BouncyCastle.Asn1.X9.IX9ObjectIdentifiers;

/// <summary>
/// The C509 Public Key Algorithms Registry, Section 8.15 of
/// draft-ietf-cose-cbor-encoded-cert-21. Each registered CBOR int value stands for a
/// complete X.509 AlgorithmIdentifier, including its parameters (for the elliptic
/// curve entries the named curve is part of the parameters), so conversion in either
/// direction is an exact table lookup.
/// </summary>
public sealed partial class C509PublicKeyAlgorithm {
	/// <summary>rsaEncryption (1.2.840.113549.1.1.1); subjectPublicKey encoded as in Section 3.2.1.</summary>
	public const int Rsa = 0;

	/// <summary>
	/// id-ecPublicKey (1.2.840.10045.2.1) on secp256r1; subjectPublicKey encoded as in Section 3.2.1.
	/// </summary>
	public const int EcSecp256r1 = 1;

	/// <summary>id-ecPublicKey (1.2.840.10045.2.1) on secp384r1.</summary>
	public const int EcSecp384r1 = 2;

	/// <summary>id-ecPublicKey (1.2.840.10045.2.1) on secp521r1.</summary>
	public const int EcSecp521r1 = 3;

	/// <summary>id-ecPublicKey (1.2.840.10045.2.1) on sm2p256v1.</summary>
	public const int EcSm2p256v1 = 6;

	/// <summary>id-X25519 (1.3.101.110).</summary>
	public const int X25519 = 8;

	/// <summary>id-X448 (1.3.101.111).</summary>
	public const int X448 = 9;

	/// <summary>id-Ed25519 (1.3.101.112).</summary>
	public const int Ed25519 = 12;

	/// <summary>id-Ed448 (1.3.101.113).</summary>
	public const int Ed448 = 13;

	/// <summary>id-ecPublicKey (1.2.840.10045.2.1) on brainpoolP256r1.</summary>
	public const int EcBrainpoolp256r1 = 24;

	/// <summary>id-ecPublicKey (1.2.840.10045.2.1) on brainpoolP384r1.</summary>
	public const int EcBrainpoolp384r1 = 25;

	/// <summary>id-ecPublicKey (1.2.840.10045.2.1) on brainpoolP512r1.</summary>
	public const int EcBrainpoolp512r1 = 26;

	/// <summary>id-ecPublicKey (1.2.840.10045.2.1) on FRP256v1.</summary>
	public const int EcFrp256v1 = 27;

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
		Register(code, new AlgorithmIdentifier(IX9ObjectIdentifiers.IdECPublicKey, namedCurve));
		codeToCurve.Put(Integers.ValueOf(code), namedCurve);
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
	/// Return true if the value identifies an id-ecPublicKey algorithm carrying a
	/// Weierstrass form point, to which the point compression of Section 3.2.1 applies.
	/// </summary>
	public static bool IsWeierstrassPoint(int value) {
		return codeToCurve.ContainsKey(Integers.ValueOf(value));
	}

	/// <summary>
	/// Return the named curve object identifier for a Weierstrass form entry, or null
	/// for any other value.
	/// </summary>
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
			Register(Rsa, new AlgorithmIdentifier(IPkcsObjectIdentifiers.RsaEncryption, DerNull.Instance));
			RegisterEC(EcSecp256r1, ISecObjectIdentifiers.SecP256r1);
			RegisterEC(EcSecp384r1, ISecObjectIdentifiers.SecP384r1);
			RegisterEC(EcSecp521r1, ISecObjectIdentifiers.SecP521r1);
			RegisterEC(EcSm2p256v1, IGMObjectIdentifiers.sm2p256v1);
			Register(X25519, new AlgorithmIdentifier(IEdECObjectIdentifiers.id_X25519));
			Register(X448, new AlgorithmIdentifier(IEdECObjectIdentifiers.id_X448));
			Register(Ed25519, new AlgorithmIdentifier(IEdECObjectIdentifiers.id_Ed25519));
			Register(Ed448, new AlgorithmIdentifier(IEdECObjectIdentifiers.id_Ed448));
			RegisterEC(EcBrainpoolp256r1, ITeleTrusTObjectIdentifiers.BrainpoolP256R1);
			RegisterEC(EcBrainpoolp384r1, ITeleTrusTObjectIdentifiers.BrainpoolP384R1);
			RegisterEC(EcBrainpoolp512r1, ITeleTrusTObjectIdentifiers.BrainpoolP512R1);
			RegisterEC(EcFrp256v1, IAnssiObjectIdentifiers.FRP256v1);
		}
	}
}
