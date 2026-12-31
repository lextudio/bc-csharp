namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using AlgorithmIdentifier = Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>Defined in <see href="https://datatracker.ietf.org/doc/rfc9629/">RFC 9629</see>.</summary>
/// <remarks>
/// <code>
///   KEMRecipientInfo ::= SEQUENCE {
///     version CMSVersion,  -- always set to 0
///     rid RecipientIdentifier,
///     kem KEMAlgorithmIdentifier,
///     kemct OCTET STRING,
///     kdf KeyDerivationAlgorithmIdentifier,
///     kekLength INTEGER (1..65535),
///     ukm [0] EXPLICIT UserKeyingMaterial OPTIONAL,
///     wrap KeyEncryptionAlgorithmIdentifier,
///     encryptedKey EncryptedKey }
/// </code>
/// </remarks>
public partial class KemRecipientInfo : Asn1Encodable {
	private static readonly BigInteger MAX_KEK_LENGTH = BigInteger.ValueOf(65535);

	private readonly DerInteger cmsVersion;

	private readonly global::Org.BouncyCastle.Asn1.Cms.RecipientIdentifier rid;

	private readonly AlgorithmIdentifier kem;

	private readonly Asn1OctetString kemct;

	private readonly AlgorithmIdentifier kdf;

	private readonly DerInteger kekLength;

	private readonly Asn1OctetString ukm;

	private readonly AlgorithmIdentifier wrap;

	private readonly Asn1OctetString encryptedKey;

	public KemRecipientInfo(global::Org.BouncyCastle.Asn1.Cms.RecipientIdentifier rid, AlgorithmIdentifier kem, Asn1OctetString kemct, AlgorithmIdentifier kdf, DerInteger kekLength, Asn1OctetString ukm, AlgorithmIdentifier wrap, Asn1OctetString encryptedKey) {
		if (kem == null) {
			throw new System.ArgumentNullException(null, "kem cannot be null");
		}
		if (wrap == null) {
			throw new System.ArgumentNullException(null, "wrap cannot be null");
		}
		CheckKekLength(kekLength);
		this.cmsVersion = DerInteger.Zero;
		this.rid = rid;
		this.kem = kem;
		this.kemct = kemct;
		this.kdf = kdf;
		this.kekLength = kekLength;
		this.ukm = ukm;
		this.wrap = wrap;
		this.encryptedKey = encryptedKey;
	}

	private KemRecipientInfo(Asn1Sequence seq) {
		if (seq.Count < 8 || seq.Count > 9) {
			throw new System.ArgumentException("bad sequence size: " + seq.Count);
		}
		cmsVersion = DerInteger.GetInstance(seq.GetObjectAt(0));
		if (!cmsVersion.HasValue(0)) {
			throw new System.ArgumentException("version must be 0");
		}
		rid = global::Org.BouncyCastle.Asn1.Cms.RecipientIdentifier.GetInstance(seq.GetObjectAt(1));
		kem = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(2));
		kemct = Asn1OctetString.GetInstance(seq.GetObjectAt(3));
		kdf = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(4));
		kekLength = DerInteger.GetInstance(seq.GetObjectAt(5));
		CheckKekLength(kekLength);
		int elt = 6;
		if (seq.GetObjectAt(6) is Asn1TaggedObject) {
			if (seq.Count != 9) {
				throw new System.ArgumentException("bad sequence size: " + seq.Count);
			}
			ukm = Asn1OctetString.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(elt++), IBerTags.ContextSpecific, 0), true);
		}
		else {
			if (seq.Count != 8) {
				throw new System.ArgumentException("bad sequence size: " + seq.Count);
			}
			ukm = null;
		}
		wrap = AlgorithmIdentifier.GetInstance(seq.GetObjectAt(elt++));
		encryptedKey = Asn1OctetString.GetInstance(seq.GetObjectAt(elt++));
	}

	public static KemRecipientInfo GetInstance(object o) {
		if (o is KemRecipientInfo) {
			return (KemRecipientInfo)o;
		}
		else if (o != null) {
			return new KemRecipientInfo(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	/// <summary>
	/// Check the kekLength is in the ASN.1 range (1..65535). The comparison is made on the
	/// BigInteger value - an out of range value may be too large for an int, and calling
	/// ASN1Integer.intValueExact() on one of those throws ArithmeticException before the
	/// range check that is meant to reject it can be applied.
	/// </summary>
	private static void CheckKekLength(DerInteger kekLength) {
		BigInteger value = kekLength.Value;
		if (value.CompareTo(MAX_KEK_LENGTH) > 0) {
			throw new System.ArgumentException("kekLength must be <= 65535");
		}
		if (value.CompareTo(BigIntegers.One) < 0) {
			throw new System.ArgumentException("kekLength must be >= 1");
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Cms.RecipientIdentifier RecipientIdentifier {
		get {
			return rid;
		}
	}

	public virtual AlgorithmIdentifier Kem {
		get {
			return kem;
		}
	}

	public virtual Asn1OctetString Kemct {
		get {
			return kemct;
		}
	}

	public virtual AlgorithmIdentifier Kdf {
		get {
			return kdf;
		}
	}

	/// <summary>
	/// Return the size of the key-encryption key, in octets. RFC 9629 requires this to be
	/// consistent with the algorithm named in the wrap field.
	/// </summary>
	/// <value>the kekLength field, always in the range 1..65535.</value>
	public virtual int KekLength {
		get {
			return kekLength.IntValueExact;
		}
	}

	public virtual AlgorithmIdentifier Wrap {
		get {
			return wrap;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1OctetString Ukm {
		get {
			if (ukm == null) {
				return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(null);
			}
			return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(ukm.GetOctets());
		}
	}

	public virtual Asn1OctetString EncryptedKey {
		get {
			return encryptedKey;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector();
		v.Add(cmsVersion);
		v.Add(rid);
		v.Add(kem);
		v.Add(kemct);
		v.Add(kdf);
		v.Add(kekLength);
		if (ukm != null) {
			v.Add(new DerTaggedObject(true, 0, ukm));
		}
		v.Add(wrap);
		v.Add(encryptedKey);
		return new DerSequence(v);
	}
}
