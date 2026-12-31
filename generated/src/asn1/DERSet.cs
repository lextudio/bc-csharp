namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>A DER encoded SET object</summary>
/// <remarks>
/// <para>
/// For X.690 syntax rules, see <see cref="Asn1Set"/>.
/// </para><para>
/// For short: Constructing this form does sort the supplied elements,
/// and the sorting happens also before serialization (if necesssary).
/// This is different from the way <see cref="BerSet"/>,<see cref="DLSet"/> does things.
/// </para>
/// </remarks>
public partial class DerSet : Asn1Set {
	internal DerSet(Asn1EncodableVector elementVector, bool doSort) : base(elementVector, doSort) {
	}

	internal DerSet(Asn1Encodable[] elements, bool doSort) : base(elements, doSort) {
	}

	internal DerSet(Asn1Encodable[] elements, Asn1Encodable[] sortedElements) : base(elements, sortedElements) {
	}

	public static DerSet Convert(Asn1Set set) {
		return (DerSet)set.ToDERObject();
	}

	private int contentsLength = -1;

	/// <summary>create an empty set</summary>
	public DerSet() {
	}

	/// <summary>create a set containing one object</summary>
	/// <param name="element">the object to go in the set</param>
	public DerSet(Asn1Encodable element) : base(element) {
	}

	/// <summary>create a set containing a vector of objects.</summary>
	/// <param name="elementVector">the vector of objects to make up the set.</param>
	public DerSet(Asn1EncodableVector elementVector) : base(elementVector, true) {
	}

	/// <summary>create a set containing an array of objects.</summary>
	/// <param name="elements">the array of objects to make up the set.</param>
	public DerSet(params Asn1Encodable[] elements) : base(elements, true) {
	}

	internal DerSet(bool isSorted, Asn1Encodable[] elements) : base(CheckSorted(isSorted), elements) {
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
	 * ASN.1 descriptions given. Rather than just outputting SET,
	 * we also have to specify CONSTRUCTED, and the objects length.
	 */
	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteIdentifier(withTag, IBerTags.Constructed | IBerTags.Set);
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

	internal override Asn1Object ToDERObject() {
		return (sortedElements != null) ? this : base.ToDERObject();
	}

	internal override Asn1Object ToDLObject() {
		return this;
	}

	private static bool CheckSorted(bool isSorted) {
		if (!isSorted) {
			throw new System.InvalidOperationException("DERSet elements should always be in sorted order");
		}
		return isSorted;
	}
}
