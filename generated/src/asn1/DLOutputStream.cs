namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Stream that outputs encoding based on definite length.</summary>
internal partial class DLOutputStream : Asn1OutputStream {
	internal DLOutputStream(OutputStream os) : base(os) {
	}

	internal override DLOutputStream GetDLSubStream() {
		return this;
	}

	internal override void WriteElements(Asn1Encodable[] elements) {
		for (int i = 0, count = elements.Length; i < count; ++i) {
			elements[i].ToAsn1Object().ToDLObject().Encode(this, true);
		}
	}

	internal override void WritePrimitive(Asn1Object primitive, bool withTag) {
		primitive.ToDLObject().Encode(this, withTag);
	}

	internal override void WritePrimitives(Asn1Object[] primitives) {
		int count = primitives.Length;
		for (int i = 0; i < count; ++i) {
			primitives[i].ToDLObject().Encode(this, true);
		}
	}
}
