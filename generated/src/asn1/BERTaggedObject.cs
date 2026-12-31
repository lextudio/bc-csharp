namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// BER TaggedObject - in ASN.1 notation this is any object preceded by
/// a [n] where n is some number - these are assumed to follow the construction
/// rules (as with sequences).
/// </summary>
public partial class BerTaggedObject : DLTaggedObject {
	internal override Asn1Object ToDERObject() => MakeDer();

	internal override Asn1Object ToDLObject() => MakeDL();

	/// <param name="tagNo">the tag number for this object.</param>
	/// <param name="obj">the tagged object.</param>
	public BerTaggedObject(int tagNo, Asn1Encodable obj) : base(true, tagNo, obj) {
	}

	public BerTaggedObject(int tagClass, int tagNo, Asn1Encodable obj) : base(true, tagClass, tagNo, obj) {
	}

	/// <param name="explicit">true if an explicitly tagged object.</param>
	/// <param name="tagNo">the tag number for this object.</param>
	/// <param name="obj">the tagged object.</param>
	public BerTaggedObject(bool @explicit, int tagNo, Asn1Encodable obj) : base(@explicit, tagNo, obj) {
	}

	public BerTaggedObject(bool @explicit, int tagClass, int tagNo, Asn1Encodable obj) : base(@explicit, tagClass, tagNo, obj) {
	}

	internal BerTaggedObject(int explicitness, int tagClass, int tagNo, Asn1Encodable obj) : base(explicitness, tagClass, tagNo, obj) {
	}

	internal override bool EncodeConstructed() {
		return this.IsExplicit || obj.ToAsn1Object().EncodeConstructed();
	}

	internal override int EncodedLength(bool withTag) {
		Asn1Object primitive = obj.ToAsn1Object();
		bool @explicit = this.IsExplicit;
		int length = primitive.EncodedLength(@explicit);
		if (@explicit) {
			length += 3;
		}
		length += withTag ? Asn1OutputStream.GetLengthOfIdentifier(tagNo) : 0;
		return length;
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		//        assert out.getClass().isAssignableFrom(ASN1OutputStream.class);
		Asn1Object primitive = obj.ToAsn1Object();
		bool @explicit = this.IsExplicit;
		if (withTag) {
			int flags = tagClass;
			if (@explicit || primitive.EncodeConstructed()) {
				flags |= IBerTags.Constructed;
			}
			@out.WriteIdentifier(true, flags, tagNo);
		}
		if (@explicit) {
			@out.Write(0x80);
			primitive.Encode(@out, true);
			@out.Write(0x00);
			@out.Write(0x00);
		}
		else {
			primitive.Encode(@out, false);
		}
	}

	internal override Asn1Sequence RebuildConstructed(Asn1Object primitive) {
		return new BerSequence(primitive);
	}

	internal override Asn1TaggedObject ReplaceTag(int tagClass, int tagNo) {
		return new BerTaggedObject(explicitness, tagClass, tagNo, obj);
	}
}
