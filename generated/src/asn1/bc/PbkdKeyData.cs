namespace Org.BouncyCastle.Asn1.BC;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1OctetString = Org.BouncyCastle.Asn1.Asn1OctetString;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using Asn1utf8String = Org.BouncyCastle.Asn1.Asn1utf8String;
using BigIntegers = Org.BouncyCastle.Utilities.BigIntegers;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using DerOctetString = Org.BouncyCastle.Asn1.DerOctetString;
using DerSequence = Org.BouncyCastle.Asn1.DerSequence;
using DerTaggedObject = Org.BouncyCastle.Asn1.DerTaggedObject;
using DerUtf8String = Org.BouncyCastle.Asn1.DerUtf8String;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/// <summary>
/// Carrier for the contents of a <c>javax.crypto.interfaces.PBEKey</c> stored
/// in a BCFKS keystore.
/// </summary>
/// <remarks>
/// <code>
///     PbkdKeyData ::= SEQUENCE {
///         keyAlgorithm   UTF8String,
///         password       OCTET STRING,
///         salt           [0] IMPLICIT OCTET STRING OPTIONAL,
///         iterationCount [1] IMPLICIT INTEGER OPTIONAL,
///         encoded        [2] IMPLICIT OCTET STRING OPTIONAL
///     }
/// </code>
/// </remarks>
public partial class PbkdKeyData : Asn1Encodable {
	private readonly Asn1utf8String keyAlgorithm;

	private readonly Asn1OctetString password;

	private readonly Asn1OctetString salt;

	private readonly DerInteger iterationCount;

	private readonly Asn1OctetString encoded;

	public PbkdKeyData(string keyAlgorithm, byte[] password, byte[] salt, int iterationCount, byte[] encoded) {
		this.keyAlgorithm = new DerUtf8String(keyAlgorithm);
		this.password = DerOctetString.FromContents(password);
		this.salt = DerOctetString.FromContentsOptional(salt);
		this.iterationCount = (iterationCount > 0) ? new DerInteger(iterationCount) : null;
		this.encoded = DerOctetString.FromContentsOptional(encoded);
	}

	private PbkdKeyData(Asn1Sequence seq) {
		this.keyAlgorithm = Asn1utf8String.GetInstance(seq.GetObjectAt(0));
		this.password = Asn1OctetString.GetInstance(seq.GetObjectAt(1));
		Asn1OctetString salt = null;
		DerInteger iterationCount = null;
		Asn1OctetString encoded = null;
		int lastTagNo = -1;
		for (int i = 2; i != seq.Count; i++) {
			Asn1TaggedObject tagged = Asn1TaggedObject.GetInstance(seq.GetObjectAt(i), IBerTags.ContextSpecific);
			if (tagged.TagNo <= lastTagNo) {
				throw new System.ArgumentException("tag [" + tagged.TagNo + "] repeated or out of order");
			}
			lastTagNo = tagged.TagNo;
			switch (tagged.TagNo) {
			case 0:
				salt = Asn1OctetString.GetInstance(tagged, false);
				break;
			case 1:
				iterationCount = DerInteger.GetInstance(tagged, false);
				break;
			case 2:
				encoded = Asn1OctetString.GetInstance(tagged, false);
				break;
			default:
				throw new System.ArgumentException("unknown tag in PbkdKeyData: " + tagged.TagNo);
			}
		}
		this.salt = salt;
		this.iterationCount = iterationCount;
		this.encoded = encoded;
	}

	public static PbkdKeyData GetInstance(object o) {
		if (o is PbkdKeyData) {
			return (PbkdKeyData)o;
		}
		else if (o != null) {
			return new PbkdKeyData(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public virtual string KeyAlgorithm {
		get {
			return keyAlgorithm.String;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1OctetString Password {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToOctets(Arrays.Clone(password.GetOctets()));
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Asn1OctetString Salt {
		get {
			return Org.BouncyCastle.Sharpen.NetTypes.ToOctets((salt != null) ? Arrays.Clone(salt.GetOctets()) : null);
		}
	}

	public virtual int IterationCount {
		get {
			return (iterationCount != null) ? BigIntegers.IntValueExact(iterationCount.Value) : 0;
		}
	}

	public virtual byte[] KeyEncoding {
		get {
			return (encoded != null) ? Arrays.Clone(encoded.GetOctets()) : null;
		}
	}

	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(5);
		v.Add(keyAlgorithm);
		v.Add(password);
		if (salt != null) {
			v.Add(new DerTaggedObject(false, 0, salt));
		}
		if (iterationCount != null) {
			v.Add(new DerTaggedObject(false, 1, iterationCount));
		}
		if (encoded != null) {
			v.Add(new DerTaggedObject(false, 2, encoded));
		}
		return new DerSequence(v);
	}
}
