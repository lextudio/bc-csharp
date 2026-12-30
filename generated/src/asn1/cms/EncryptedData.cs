namespace Org.BouncyCastle.Asn1.Cms;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1Set = Org.BouncyCastle.Asn1.Asn1Set;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BerSequence = Org.BouncyCastle.Asn1.BerSequence;
using BerTaggedObject = Org.BouncyCastle.Asn1.BerTaggedObject;
using DerInteger = Org.BouncyCastle.Asn1.DerInteger;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

/*
 * <a href="https://tools.ietf.org/html/rfc5652#section-8">RFC 5652</a> EncryptedData object.
 * <p>
 * <pre>
 * EncryptedData ::= SEQUENCE {
 *     version CMSVersion,
 *     encryptedContentInfo EncryptedContentInfo,
 *     unprotectedAttrs [1] IMPLICIT UnprotectedAttributes OPTIONAL }
 * </pre>
 */
public partial class EncryptedData : Asn1Encodable {
	private DerInteger version;

	private global::Org.BouncyCastle.Asn1.Cms.EncryptedContentInfo encryptedContentInfo;

	private Asn1Set unprotectedAttrs;

	/*
	 * Return an EncryptedData object from the given object.
	 * <p>
	 * Accepted inputs:
	 * <ul>
	 * <li> null &rarr; null
	 * <li> {@link EncryptedData} object
	 * <li> {@link org.bouncycastle.asn1.ASN1Sequence#getInstance(java.lang.Object) ASN1Sequence} input formats
	 * </ul>
	 *
	 * @param o the object we want converted.
	 * @throws IllegalArgumentException if the object cannot be converted.
	 */
	public static EncryptedData GetInstance(object o) {
		if (o is EncryptedData) {
			return (EncryptedData)o;
		}
		if (o != null) {
			return new EncryptedData(Asn1Sequence.GetInstance(o));
		}
		return null;
	}

	public EncryptedData(global::Org.BouncyCastle.Asn1.Cms.EncryptedContentInfo encInfo) : this(encInfo, null) {
	}

	public EncryptedData(global::Org.BouncyCastle.Asn1.Cms.EncryptedContentInfo encInfo, Asn1Set unprotectedAttrs) {
		this.version = unprotectedAttrs == null ? DerInteger.Zero : DerInteger.Two;
		this.encryptedContentInfo = encInfo;
		this.unprotectedAttrs = unprotectedAttrs;
	}

	private EncryptedData(Asn1Sequence seq) {
		if (seq.Count < 2 || seq.Count > 3) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		this.version = DerInteger.GetInstance(seq.GetObjectAt(0));
		this.encryptedContentInfo = global::Org.BouncyCastle.Asn1.Cms.EncryptedContentInfo.GetInstance(seq.GetObjectAt(1));
		if (seq.Count == 3) {
			this.unprotectedAttrs = Asn1Set.GetInstance(Asn1TaggedObject.GetInstance(seq.GetObjectAt(2), IBerTags.CONTEXT_SPECIFIC, 1), false);
		}
	}

	public virtual DerInteger Version {
		get {
			return version;
		}
	}

	public virtual global::Org.BouncyCastle.Asn1.Cms.EncryptedContentInfo EncryptedContentInfo {
		get {
			return encryptedContentInfo;
		}
	}

	public virtual Asn1Set UnprotectedAttrs {
		get {
			return unprotectedAttrs;
		}
	}

	/*
	 * @return a basic ASN.1 object representation.
	 */
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(3);
		v.Add(version);
		v.Add(encryptedContentInfo);
		if (unprotectedAttrs != null) {
			v.Add(new BerTaggedObject(false, 1, unprotectedAttrs));
		}
		return new BerSequence(v);
	}
}
