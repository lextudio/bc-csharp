namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;

/// <summary>
/// X.509 Section 9.8.3.
///
/// This extension may be used as a public-key certificate extension, a CRL extension or an AVL extension. It shall contain
/// the algorithm identifier for the alternative digital signature algorithm used by the signer when creating an alternative
/// digital signature and by the relying party when validating the alternative digital signature.
/// </summary>
/// <remarks>
/// <code>
/// altSignatureAlgorithm EXTENSION ::= {
///     SYNTAX AltSignatureAlgorithm
///     IDENTIFIED BY id-ce-altSignatureAlgorithm }
///
/// AltSignatureAlgorithm ::= AlgorithmIdentifier{{SupportedAlgorithms}}
/// </code>
/// When the altSignatureAlgorithm extension is included in a particular value that is an instance of a data type that
/// supports extensions, the altSignatureValue extension shall also be included.
///
/// NOTE 1 – By having a separate altSignatureAlgorithm extension, instead of having it combined with the
/// altSignatureValue extension, the alternative digital signature algorithm is protected by the alternative signature.
/// This extension may be flagged either as critical or as non-critical.
///
/// NOTE 2 – It is recommended that it be flagged as non-critical. Flagging it as critical would require all relying parties to understand
/// the extension and the alternative public-key algorithms
/// </remarks>
public partial class AltSignatureAlgorithm : Asn1Encodable {
	private readonly AlgorithmIdentifier algorithm;

	public static AltSignatureAlgorithm GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(AlgorithmIdentifier.GetInstance(obj, @explicit));
	}

	public static AltSignatureAlgorithm GetInstance(object obj) {
		if (obj is AltSignatureAlgorithm) {
			return (AltSignatureAlgorithm)obj;
		}
		else if (obj != null) {
			return new AltSignatureAlgorithm(AlgorithmIdentifier.GetInstance(obj));
		}
		return null;
	}

	public static AltSignatureAlgorithm FromExtensions(global::Org.BouncyCastle.Asn1.X509.X509Extensions extensions) {
		Extensions extensions_ = Extensions.GetInstance(extensions);
		return GetInstance(Extensions.GetExtensionParsedValue(extensions_, Extension.altSignatureAlgorithm));
	}

	public AltSignatureAlgorithm(AlgorithmIdentifier algorithm) {
		this.algorithm = algorithm;
	}

	public AltSignatureAlgorithm(DerObjectIdentifier algorithm) : this(algorithm, null) {
	}

	public AltSignatureAlgorithm(DerObjectIdentifier algorithm, Asn1Encodable parameters) {
		this.algorithm = new AlgorithmIdentifier(algorithm, parameters);
	}

	/// <summary>
	/// Return the algorithm identifier representing the alternate signature algorithm
	/// used to generate the alternate signature algorithm value extension.
	/// </summary>
	/// <returns>alternate signature algorithm identifier.</returns>
	public virtual AlgorithmIdentifier Algorithm {
		get {
			return algorithm;
		}
	}

	public override Asn1Object ToAsn1Object() {
		return algorithm.ToAsn1Object();
	}
}
