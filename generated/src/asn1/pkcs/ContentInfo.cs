namespace Org.BouncyCastle.Asn1.Pkcs;

using Org.BouncyCastle.Sharpen;
using Asn1Encodable = Org.BouncyCastle.Asn1.Asn1Encodable;
using Asn1EncodableVector = Org.BouncyCastle.Asn1.Asn1EncodableVector;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using Asn1Sequence = Org.BouncyCastle.Asn1.Asn1Sequence;
using Asn1TaggedObject = Org.BouncyCastle.Asn1.Asn1TaggedObject;
using BerSequence = Org.BouncyCastle.Asn1.BerSequence;
using BerTaggedObject = Org.BouncyCastle.Asn1.BerTaggedObject;
using DLSequence = Org.BouncyCastle.Asn1.DLSequence;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using IBerTags = Org.BouncyCastle.Asn1.IBerTags;

public partial class ContentInfo : Asn1Encodable, IPkcsObjectIdentifiers {
	private DerObjectIdentifier contentType;

	private Asn1Encodable content;

	private bool isBer = true;

	public static ContentInfo GetInstance(object obj) {
		if (obj is ContentInfo) {
			return (ContentInfo)obj;
		}
		if (obj != null) {
			return new ContentInfo(Asn1Sequence.GetInstance(obj));
		}
		return null;
	}

	private ContentInfo(Asn1Sequence seq) {
		if (seq.Count < 1 || seq.Count > 2) {
			throw new System.ArgumentException("Bad sequence size: " + seq.Count);
		}
		contentType = DerObjectIdentifier.GetInstance(seq.GetObjectAt(0));
		if (seq.Count > 1) {
			content = Asn1TaggedObject.GetInstance(seq.GetObjectAt(1), IBerTags.ContextSpecific, 0).ExplicitBaseObject;
		}
		isBer = seq is BerSequence;
	}

	public ContentInfo(DerObjectIdentifier contentType, Asn1Encodable content) {
		this.contentType = contentType;
		this.content = content;
	}

	public virtual DerObjectIdentifier ContentType {
		get {
			return contentType;
		}
	}

	public virtual Asn1Encodable Content {
		get {
			return content;
		}
	}

	/// <summary>Produce an object suitable for an ASN1OutputStream.</summary>
	/// <remarks>
	/// <code>
	/// ContentInfo ::= SEQUENCE {
	///          contentType ContentType,
	///          content
	///          [0] EXPLICIT ANY DEFINED BY contentType OPTIONAL }
	/// </code>
	/// </remarks>
	public override Asn1Object ToAsn1Object() {
		Asn1EncodableVector v = new Asn1EncodableVector(2);
		v.Add(contentType);
		if (content != null) {
			v.Add(new BerTaggedObject(true, 0, content));
		}
		if (isBer) {
			return new BerSequence(v);
		}
		else {
			return new DLSequence(v);
		}
	}
}
