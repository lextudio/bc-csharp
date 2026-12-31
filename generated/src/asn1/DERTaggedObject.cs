namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// DER TaggedObject - in ASN.1 notation this is any object preceded by
/// a [n] where n is some number - these are assumed to follow the construction
/// rules (as with sequences).
/// </summary>
public partial class DerTaggedObject : Asn1TaggedObject {
	public DerTaggedObject(int tagNo, Asn1Encodable encodable) : base(true, tagNo, encodable) {
	}

	public DerTaggedObject(int tagClass, int tagNo, Asn1Encodable obj) : base(true, tagClass, tagNo, obj) {
	}

	/// <param name="explicit">true if an explicitly tagged object.</param>
	/// <param name="tagNo">the tag number for this object.</param>
	/// <param name="obj">the tagged object.</param>
	public DerTaggedObject(bool @explicit, int tagNo, Asn1Encodable obj) : base(@explicit, tagNo, obj) {
	}

	public DerTaggedObject(bool @explicit, int tagClass, int tagNo, Asn1Encodable obj) : base(@explicit, tagClass, tagNo, obj) {
	}

	internal DerTaggedObject(int explicitness, int tagClass, int tagNo, Asn1Encodable obj) : base(explicitness, tagClass, tagNo, obj) {
	}

	internal override bool EncodeConstructed() {
		return this.IsExplicit || obj.ToAsn1Object().ToDERObject().EncodeConstructed();
	}

	internal override int EncodedLength(bool withTag) {
		Asn1Object primitive = obj.ToAsn1Object().ToDERObject();
		bool @explicit = this.IsExplicit;
		int length = primitive.EncodedLength(@explicit);
		if (@explicit) {
			length += Asn1OutputStream.GetLengthOfDL(length);
		}
		length += withTag ? Asn1OutputStream.GetLengthOfIdentifier(tagNo) : 0;
		return length;
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		//      assert out.getClass().isAssignableFrom(DEROutputStream.class);
		Asn1Object primitive = obj.ToAsn1Object().ToDERObject();
		bool @explicit = this.IsExplicit;
		if (withTag) {
			int flags = tagClass;
			if (@explicit || primitive.EncodeConstructed()) {
				flags |= IBerTags.Constructed;
			}
			@out.WriteIdentifier(true, flags, tagNo);
		}
		if (@explicit) {
			@out.WriteDL(primitive.EncodedLength(true));
		}
		primitive.Encode(@out.GetDERSubStream(), @explicit);
	}

	internal override Asn1Sequence RebuildConstructed(Asn1Object primitive) {
		return new DerSequence(primitive);
	}

	internal override Asn1TaggedObject ReplaceTag(int tagClass, int tagNo) {
		return new DerTaggedObject(explicitness, tagClass, tagNo, obj);
	}

	internal override Asn1Object ToDERObject() {
		return this;
	}

	internal override Asn1Object ToDLObject() {
		return this;
	}
}
