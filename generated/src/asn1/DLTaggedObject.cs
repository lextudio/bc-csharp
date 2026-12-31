namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// Definite Length TaggedObject - in ASN.1 notation this is any object preceded by
/// a [n] where n is some number - these are assumed to follow the construction
/// rules (as with sequences).
/// </summary>
public partial class DLTaggedObject : DerTaggedObject {
	internal override Asn1Object ToDERObject() => MakeDer();

	public DLTaggedObject(int tagNo, Asn1Encodable encodable) : base(true, tagNo, encodable) {
	}

	public DLTaggedObject(int tagClass, int tagNo, Asn1Encodable encodable) : base(true, tagClass, tagNo, encodable) {
	}

	/// <param name="explicit">true if an explicitly tagged object.</param>
	/// <param name="tagNo">the tag number for this object.</param>
	/// <param name="obj">the tagged object.</param>
	public DLTaggedObject(bool @explicit, int tagNo, Asn1Encodable obj) : base(@explicit, tagNo, obj) {
	}

	public DLTaggedObject(bool @explicit, int tagClass, int tagNo, Asn1Encodable obj) : base(@explicit, tagClass, tagNo, obj) {
	}

	internal DLTaggedObject(int explicitness, int tagClass, int tagNo, Asn1Encodable obj) : base(explicitness, tagClass, tagNo, obj) {
	}

	internal override bool EncodeConstructed() {
		return this.IsExplicit || obj.ToAsn1Object().ToDLObject().EncodeConstructed();
	}

	internal override int EncodedLength(bool withTag) {
		Asn1Object primitive = obj.ToAsn1Object().ToDLObject();
		bool @explicit = this.IsExplicit;
		int length = primitive.EncodedLength(@explicit);
		if (@explicit) {
			length += Asn1OutputStream.GetLengthOfDL(length);
		}
		length += withTag ? Asn1OutputStream.GetLengthOfIdentifier(tagNo) : 0;
		return length;
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		//        assert out.getClass().isAssignableFrom(DLOutputStream.class);
		Asn1Object primitive = obj.ToAsn1Object().ToDLObject();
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
		primitive.Encode(@out.GetDLSubStream(), @explicit);
	}

	internal override Asn1Sequence RebuildConstructed(Asn1Object primitive) {
		return new DLSequence(primitive);
	}

	internal override Asn1TaggedObject ReplaceTag(int tagClass, int tagNo) {
		return new DLTaggedObject(explicitness, tagClass, tagNo, obj);
	}

	internal override Asn1Object ToDLObject() {
		return this;
	}
}
