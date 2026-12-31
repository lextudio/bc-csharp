namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Indefinite length <c>SET</c> and <c>SET OF</c> constructs.</summary>
/// <remarks>
/// <para>
/// Note: This does not know which syntax the set is!
/// </para><para>
/// Length field has value 0x80, and the set ends with two bytes of: 0x00, 0x00.
/// </para><para>
/// For X.690 syntax rules, see <see cref="Asn1Set"/>.
/// </para><para>
/// In brief: Constructing this form does not sort the supplied elements,
/// nor does the sorting happen before serialization. This is different
/// from the way <see cref="DerSet"/> does things.
/// </para>
/// </remarks>
public partial class BerSet : DLSet {
	internal override Asn1Object ToDERObject() => MakeDer();

	internal override Asn1Object ToDLObject() => MakeDL();

	/// <summary>Create an empty SET.</summary>
	public BerSet() {
	}

	/// <summary>Create a SET containing one object.</summary>
	/// <param name="element">- a single object that makes up the set.</param>
	public BerSet(Asn1Encodable element) : base(element) {
	}

	/// <summary>Create a SET containing multiple objects.</summary>
	/// <param name="elementVector">a vector of objects making up the set.</param>
	public BerSet(Asn1EncodableVector elementVector) : base(elementVector, false) {
	}

	/// <summary>Create a SET from an array of objects.</summary>
	/// <param name="elements">an array of ASN.1 objects.</param>
	public BerSet(params Asn1Encodable[] elements) : base(elements, false) {
	}

	internal BerSet(bool isSorted, Asn1Encodable[] elements) : base(isSorted, elements) {
	}

	internal override int EncodedLength(bool withTag) {
		int totalLength = withTag ? 4 : 3;
		for (int i = 0, count = elements.Length; i < count; ++i) {
			Asn1Object p = elements[i].ToAsn1Object();
			totalLength += p.EncodedLength(true);
		}
		return totalLength;
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteEncodingIL(withTag, IBerTags.Constructed | IBerTags.Set, elements);
	}
}
