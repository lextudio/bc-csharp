namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Indefinite length SEQUENCE of objects.</summary>
/// <remarks>
/// <para>
/// Length field has value 0x80, and the sequence ends with two bytes of: 0x00, 0x00.
/// </para><para>
/// For X.690 syntax rules, see <see cref="Asn1Sequence"/>.
/// </para>
/// </remarks>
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

	/// <summary>Create an empty sequence.</summary>
	public BerSequence() {
	}

	/// <summary>Create a sequence containing one object.</summary>
	/// <param name="element">the object to go in the sequence.</param>
	public BerSequence(Asn1Encodable element) : base(element) {
	}

	/// <summary>Create a sequence containing two objects.</summary>
	/// <param name="element1">the first object to go in the sequence.</param>
	/// <param name="element2">the second object to go in the sequence.</param>
	public BerSequence(Asn1Encodable element1, Asn1Encodable element2) : base(element1, element2) {
	}

	/// <summary>Create a sequence containing a vector of objects.</summary>
	public BerSequence(Asn1EncodableVector elementVector) : base(elementVector) {
	}

	/// <summary>Create a sequence containing an array of objects.</summary>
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
		@out.WriteEncodingIL(withTag, IBerTags.Constructed | IBerTags.Sequence, elements);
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
