namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/*
 * The DLSequence encodes a SEQUENCE using definite length form.
 */
public partial class DLSequence : DerSequence {
	internal override Asn1Object ToDERObject() => MakeDer();

	public static readonly DLSequence Empty = new DLSequence();

	public static DLSequence Convert(Asn1Sequence seq) {
		return (DLSequence)seq.ToDLObject();
	}

	public static DLSequence FromElementsOptional(Asn1Encodable[] elements) {
		if (elements == null) {
			return null;
		}
		return elements.Length < 1 ? Empty : new DLSequence(elements);
	}

	private int contentsLength = -1;

	/*
	 * Create an empty sequence.
	 */
	public DLSequence() {
	}

	/*
	 * Create a sequence containing one object.
	 * @param element the object to go in the sequence.
	 */
	public DLSequence(Asn1Encodable element) : base(element) {
	}

	/*
	 * Create a sequence containing two objects.
	 * @param element1 the first object to go in the sequence.
	 * @param element2 the second object to go in the sequence.
	 */
	public DLSequence(Asn1Encodable element1, Asn1Encodable element2) : base(element1, element2) {
	}

	/*
	 * create a sequence containing a vector of objects.
	 * @param elementVector the vector of objects to make up the sequence.
	 */
	public DLSequence(Asn1EncodableVector elementVector) : base(elementVector) {
	}

	/*
	 * create a sequence containing an array of objects.
	 * @param elements the array of objects to make up the sequence.
	 */
	public DLSequence(params Asn1Encodable[] elements) : base(elements) {
	}

	internal DLSequence(Asn1Encodable[] elements, bool clone) : base(elements, clone) {
	}

	private int GetContentsLength() {
		if (contentsLength < 0) {
			int count = elements.Length;
			int totalLength = 0;
			for (int i = 0; i < count; ++i) {
				Asn1Object dlObject = elements[i].ToAsn1Object().ToDLObject();
				totalLength += dlObject.EncodedLength(true);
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
	 * As DL requires the constructed, definite-length model to
	 * be used for structured types, this varies slightly from the
	 * ASN.1 descriptions given. Rather than just outputting SEQUENCE,
	 * we also have to specify CONSTRUCTED, and the objects length.
	 */
	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteIdentifier(withTag, IBerTags.CONSTRUCTED | IBerTags.SEQUENCE);
		Asn1OutputStream dlOut = @out.GetDLSubStream();
		int count = elements.Length;
		if (contentsLength >= 0 || count > 16) {
			@out.WriteDL(GetContentsLength());
			for (int i = 0; i < count; ++i) {
				dlOut.WritePrimitive(elements[i].ToAsn1Object(), true);
			}
		}
		else {
			int totalLength = 0;
			Asn1Object[] dlObjects = new Asn1Object[count];
			for (int i = 0; i < count; ++i) {
				Asn1Object dlObject = elements[i].ToAsn1Object().ToDLObject();
				dlObjects[i] = dlObject;
				totalLength += dlObject.EncodedLength(true);
			}
			this.contentsLength = totalLength;
			@out.WriteDL(totalLength);
			for (int i = 0; i < count; ++i) {
				dlOut.WritePrimitive(dlObjects[i], true);
			}
		}
	}

	internal override DerBitString ToASN1BitString() {
		return new DLBitString(BerBitString.FlattenBitStrings(GetConstructedBitStrings()), false);
	}

	internal override Asn1External ToASN1External() {
		return DLExternal.FromSequence(this);
	}

	internal override Asn1OctetString ToASN1OctetString() {
		// NOTE: There is no DLOctetString
		return new DerOctetString(BerOctetString.FlattenOctetStrings(GetConstructedOctetStrings()));
	}

	internal override Asn1Set ToASN1Set() {
		return new DLSet(false, ToArrayInternal());
	}

	internal override Asn1Object ToDLObject() {
		return this;
	}
}
