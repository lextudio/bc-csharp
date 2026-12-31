namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>The DLSequence encodes a SEQUENCE using definite length form.</summary>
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

	/// <summary>Create an empty sequence.</summary>
	public DLSequence() {
	}

	/// <summary>Create a sequence containing one object.</summary>
	/// <param name="element">the object to go in the sequence.</param>
	public DLSequence(Asn1Encodable element) : base(element) {
	}

	/// <summary>Create a sequence containing two objects.</summary>
	/// <param name="element1">the first object to go in the sequence.</param>
	/// <param name="element2">the second object to go in the sequence.</param>
	public DLSequence(Asn1Encodable element1, Asn1Encodable element2) : base(element1, element2) {
	}

	/// <summary>create a sequence containing a vector of objects.</summary>
	/// <param name="elementVector">the vector of objects to make up the sequence.</param>
	public DLSequence(Asn1EncodableVector elementVector) : base(elementVector) {
	}

	/// <summary>create a sequence containing an array of objects.</summary>
	/// <param name="elements">the array of objects to make up the sequence.</param>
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

	/// <summary>A note on the implementation:</summary>
	/// <remarks>
	/// As DL requires the constructed, definite-length model to
	/// be used for structured types, this varies slightly from the
	/// ASN.1 descriptions given. Rather than just outputting SEQUENCE,
	/// we also have to specify CONSTRUCTED, and the objects length.
	/// </remarks>
	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteIdentifier(withTag, IBerTags.Constructed | IBerTags.Sequence);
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
