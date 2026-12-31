namespace Org.BouncyCastle.Asn1.CryptoPro;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;

/// <summary>The AlgorithmIdentifier parameters for GOST R 34.10-2001 and GOST R 34.10-2012 keys.</summary>
/// <remarks>
/// <para>
/// This type covers two structures:
/// <code>
/// GostR3410-2001-PublicKeyParameters ::= SEQUENCE {      -- RFC 4491, Section 2.3.2
///     publicKeyParamSet   OBJECT IDENTIFIER,
///     digestParamSet      OBJECT IDENTIFIER,
///     encryptionParamSet  OBJECT IDENTIFIER DEFAULT id-Gost28147-89-CryptoPro-A-ParamSet
/// }
///
/// GostR3410-2012-PublicKeyParameters ::= SEQUENCE {      -- RFC 9215, Section 4.2
///     publicKeyParamSet   OBJECT IDENTIFIER,
///     digestParamSet      OBJECT IDENTIFIER OPTIONAL
/// }
/// </code>
/// digestParamSet and encryptionParamSet are consecutive, untagged, and of the same type, so a second
/// element cannot be distinguished by type alone. It is always digestParamSet: the 2001 structure requires
/// digestParamSet ahead of the DEFAULT encryptionParamSet, and the 2012 structure has no encryptionParamSet.
/// </para><para>
/// RFC 9215 requires digestParamSet to be omitted for id-tc26-gost-3410-12-256-paramSetB/C/D and says it
/// should be omitted for paramSetA and the 512-bit parameter sets. A digestParamSet present alongside any of
/// those is nevertheless accepted on decode, since older implementations emitted one.</para>
/// </remarks>
public partial class Gost3410PublicKeyAlgParameters : Asn1Encodable {
	private DerObjectIdentifier publicKeyParamSet;

	private DerObjectIdentifier digestParamSet;

	private DerObjectIdentifier encryptionParamSet;

	public static Gost3410PublicKeyAlgParameters GetInstance(Asn1TaggedObject obj, bool @explicit) {
		return GetInstance(Asn1Sequence.GetInstance(obj, @explicit));
	}

	public static Gost3410PublicKeyAlgParameters GetInstance(object obj) {
		if (obj is Gost3410PublicKeyAlgParameters) {
			return (Gost3410PublicKeyAlgParameters)obj;
		}
		if (obj != null) {
			return new Gost3410PublicKeyAlgParameters(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	public Gost3410PublicKeyAlgParameters(DerObjectIdentifier publicKeyParamSet, DerObjectIdentifier digestParamSet) : this(publicKeyParamSet, digestParamSet, null) {
	}

	/// <param name="publicKeyParamSet">the public key parameter set; required.</param>
	/// <param name="digestParamSet">
	/// the digest parameter set; may be null for GOST R 34.10-2012 keys (RFC 9215,
	///                       Section 4.2), but is required for GOST R 34.10-2001 keys (RFC 4491,
	///                       Section 2.3.2).
	/// </param>
	/// <param name="encryptionParamSet">
	/// the encryption parameter set; may be null. Only meaningful with a non-null
	///                           digestParamSet, since it can only be encoded as the third element.
	/// </param>
	public Gost3410PublicKeyAlgParameters(DerObjectIdentifier publicKeyParamSet, DerObjectIdentifier digestParamSet, DerObjectIdentifier encryptionParamSet) {
		if (publicKeyParamSet == null) {
			throw new System.ArgumentNullException(null, "'publicKeyParamSet' cannot be null");
		}
		if (digestParamSet == null && encryptionParamSet != null) {
			throw new System.ArgumentException("encryptionParamSet requires digestParamSet");
		}
		this.publicKeyParamSet = publicKeyParamSet;
		this.digestParamSet = digestParamSet;
		this.encryptionParamSet = encryptionParamSet;
	}

	private Gost3410PublicKeyAlgParameters(Asn1Sequence seq) {
		int count = seq.Count;
		if (count < 1 || count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + count);
		}
		this.publicKeyParamSet = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		// NOTE: Two consecutive untagged OPTIONALs of the same type cannot be told apart by the reads below;
		// the greedy assignment (a second element is always digestParamSet) is correct here only because of
		// the structure rules recorded in the class documentation.
		if (count > 1) {
			this.digestParamSet = DerObjectIdentifier.GetInstance(seq.GetObjectAt(1));
		}
		if (count > 2) {
			this.encryptionParamSet = DerObjectIdentifier.GetInstance(seq.GetObjectAt(2));
		}
	}

	public virtual DerObjectIdentifier PublicKeyParamSet {
		get {
			return publicKeyParamSet;
		}
	}

	public virtual DerObjectIdentifier DigestParamSet {
		get {
			return digestParamSet;
		}
	}

	public virtual DerObjectIdentifier EncryptionParamSet {
		get {
			return encryptionParamSet;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(publicKeyParamSet);
		if (digestParamSet != null) {
			v.Add(digestParamSet);
		}
		if (encryptionParamSet != null) {
			v.Add(encryptionParamSet);
		}
		return new DerSequence(v);
	}
}
