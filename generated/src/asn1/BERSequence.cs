namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Indefinite length SEQUENCE of objects.
 * <p>
 * Length field has value 0x80, and the sequence ends with two bytes of: 0x00, 0x00.
 * </p><p>
 * For X.690 syntax rules, see {@link ASN1Sequence}.
 * </p>
 */
public partial class BerSequence : DLSequence {
	internal override Asn1Object ToDERObject() => MakeDer();

	internal override Asn1Object ToDLObject() => MakeDL();

	public static readonly BerSequence Empty = new BerSequence();

	public static BerSequence FromElementsOptional(Asn1Encodable[] elements) {
		if (elements == null) {
			return null;
		}
		return elements.Length < 1 ? Empty : new BerSequence(elements);
	}

	/*
	 * Create an empty sequence.
	 */
	public BerSequence() {
	}

	/*
	 * Create a sequence containing one object.
	 * @param element the object to go in the sequence.
	 */
	public BerSequence(Asn1Encodable element) : base(element) {
	}

	/*
	 * Create a sequence containing two objects.
	 * @param element1 the first object to go in the sequence.
	 * @param element2 the second object to go in the sequence.
	 */
	public BerSequence(Asn1Encodable element1, Asn1Encodable element2) : base(element1, element2) {
	}

	/*
	 * Create a sequence containing a vector of objects.
	 */
	public BerSequence(Asn1EncodableVector elementVector) : base(elementVector) {
	}

	/*
	 * Create a sequence containing an array of objects.
	 */
	public BerSequence(params Asn1Encodable[] elements) : base(elements) {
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
		@out.WriteEncodingIL(withTag, IBerTags.CONSTRUCTED | IBerTags.SEQUENCE, elements);
	}

	internal override DerBitString ToASN1BitString() {
		return new BerBitString(GetConstructedBitStrings());
	}

	internal override Asn1External ToASN1External() {
		// TODO There is currently no BERExternal class
		return ((Asn1Sequence)ToDLObject()).ToASN1External();
	}

	internal override Asn1OctetString ToASN1OctetString() {
		return new BerOctetString(GetConstructedOctetStrings());
	}

	internal override Asn1Set ToASN1Set() {
		return new BerSet(false, ToArrayInternal());
	}
}
