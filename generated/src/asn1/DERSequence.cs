namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * Definite length SEQUENCE, encoding tells explicit number of bytes
 * that the content of this sequence occupies.
 * <p>
 * For X.690 syntax rules, see {@link ASN1Sequence}.
 */
public partial class DerSequence : Asn1Sequence {
	public static readonly DerSequence Empty = new DerSequence();

	public static DerSequence Convert(Asn1Sequence seq) {
		return (DerSequence)seq.ToDERObject();
	}

	public static DerSequence FromElementsOptional(Asn1Encodable[] elements) {
		if (elements == null) {
			return null;
		}
		return elements.Length < 1 ? Empty : new DerSequence(elements);
	}

	private int contentsLength = -1;

	/*
	 * Create an empty sequence.
	 */
	public DerSequence() {
	}

	/*
	 * Create a sequence containing one object.
	 * @param element the object to go in the sequence.
	 */
	public DerSequence(Asn1Encodable element) : base(element) {
	}

	/*
	 * Create a sequence containing two objects.
	 * @param element1 the first object to go in the sequence.
	 * @param element2 the second object to go in the sequence.
	 */
	public DerSequence(Asn1Encodable element1, Asn1Encodable element2) : base(element1, element2) {
	}

	/*
	 * Create a sequence containing a vector of objects.
	 * @param elementVector the vector of objects to make up the sequence.
	 */
	public DerSequence(Asn1EncodableVector elementVector) : base(elementVector) {
	}

	/*
	 * Create a sequence containing an array of objects.
	 * @param elements the array of objects to make up the sequence.
	 */
	public DerSequence(params Asn1Encodable[] elements) : base(elements) {
	}

	internal DerSequence(Asn1Encodable[] elements, bool clone) : base(elements, clone) {
	}

	private int GetContentsLength() {
		if (contentsLength < 0) {
			int count = elements.Length;
			int totalLength = 0;
			for (int i = 0; i < count; ++i) {
				Asn1Object derObject = elements[i].ToAsn1Object().ToDERObject();
				totalLength += derObject.EncodedLength(true);
			}
			this.contentsLength = totalLength;
		}
		return contentsLength;
	}

	internal override int EncodedLength(bool withTag) {
		return Asn1OutputStream.GetLengthOfEncodingDL(withTag, GetContentsLength());
	}

	/*
	 * A note on the implementation:
	 * <p>
	 * As DER requires the constructed, definite-length model to
	 * be used for structured types, this varies slightly from the
	 * ASN.1 descriptions given. Rather than just outputting SEQUENCE,
	 * we also have to specify CONSTRUCTED, and the objects length.
	 */
	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteIdentifier(withTag, IBerTags.CONSTRUCTED | IBerTags.SEQUENCE);
		DerOutputStream derOut = @out.GetDERSubStream();
		int count = elements.Length;
		if (contentsLength >= 0 || count > 16) {
			@out.WriteDL(GetContentsLength());
			for (int i = 0; i < count; ++i) {
				Asn1Object derObject = elements[i].ToAsn1Object().ToDERObject();
				derObject.Encode(derOut, true);
			}
		}
		else {
			int totalLength = 0;
			Asn1Object[] derObjects = new Asn1Object[count];
			for (int i = 0; i < count; ++i) {
				Asn1Object derObject = elements[i].ToAsn1Object().ToDERObject();
				derObjects[i] = derObject;
				totalLength += derObject.EncodedLength(true);
			}
			this.contentsLength = totalLength;
			@out.WriteDL(totalLength);
			for (int i = 0; i < count; ++i) {
				derObjects[i].Encode(derOut, true);
			}
		}
	}

	internal override DerBitString ToASN1BitString() {
		return new DerBitString(BerBitString.FlattenBitStrings(GetConstructedBitStrings()), false);
	}

	internal override Asn1External ToASN1External() {
		return DerExternal.FromSequence(this);
	}

	internal override Asn1OctetString ToASN1OctetString() {
		return new DerOctetString(BerOctetString.FlattenOctetStrings(GetConstructedOctetStrings()));
	}

	internal override Asn1Set ToASN1Set() {
		// NOTE: DLSet is intentional, we don't want sorting
		return new DLSet(false, ToArrayInternal());
	}

	internal override Asn1Object ToDERObject() {
		return this;
	}

	internal override Asn1Object ToDLObject() {
		return this;
	}
}
