namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Indefinite length <code>SET</code> and <code>SET OF</code> constructs.
 * <p>
 * Note: This does not know which syntax the set is!
 * </p><p>
 * Length field has value 0x80, and the set ends with two bytes of: 0x00, 0x00.
 * </p><p>
 * For X.690 syntax rules, see {@link ASN1Set}.
 * </p><p>
 * In brief: Constructing this form does not sort the supplied elements,
 * nor does the sorting happen before serialization. This is different
 * from the way {@link DERSet} does things.
 * </p>
 */
public partial class BerSet : DLSet {
	internal override Asn1Object ToDERObject() => MakeDer();

	internal override Asn1Object ToDLObject() => MakeDL();

	/*
	 * Create an empty SET.
	 */
	public BerSet() {
	}

	/*
	 * Create a SET containing one object.
	 *
	 * @param element - a single object that makes up the set.
	 */
	public BerSet(Asn1Encodable element) : base(element) {
	}

	/*
	 * Create a SET containing multiple objects.
	 * @param elementVector a vector of objects making up the set.
	 */
	public BerSet(Asn1EncodableVector elementVector) : base(elementVector, false) {
	}

	/*
	 * Create a SET from an array of objects.
	 * @param elements an array of ASN.1 objects.
	 */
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
		@out.WriteEncodingIL(withTag, IBerTags.CONSTRUCTED | IBerTags.SET, elements);
	}
}
