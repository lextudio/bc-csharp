namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Exceptions = Org.BouncyCastle.Utilities.Exceptions;

/// <summary>Stream that outputs encoding based on distinguished encoding rules.</summary>
internal partial class DerOutputStream : DLOutputStream {
	internal DerOutputStream(OutputStream os) : base(os) {
	}

	internal override DerOutputStream GetDERSubStream() {
		return this;
	}

	internal override void WriteElements(Asn1Encodable[] elements) {
		for (int i = 0, count = elements.Length; i < count; ++i) {
			try {
				elements[i].ToAsn1Object().ToDERObject().Encode(this, true);
			}
			catch (DerEncodingException e) {
				throw Exceptions.IoException(e.Message, e);
			}
		}
	}

	internal override void WritePrimitive(Asn1Object primitive, bool withTag) {
		try {
			primitive.ToDERObject().Encode(this, withTag);
		}
		catch (DerEncodingException e) {
			throw Exceptions.IoException(e.Message, e);
		}
	}

	internal override void WritePrimitives(Asn1Object[] primitives) {
		int count = primitives.Length;
		for (int i = 0; i < count; ++i) {
			try {
				primitives[i].ToDERObject().Encode(this, true);
			}
			catch (DerEncodingException e) {
				throw Exceptions.IoException(e.Message, e);
			}
		}
	}
}
