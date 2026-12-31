namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>ASN.1 OctetStrings, with indefinite length rules, and constructed form support.</summary>
/// <remarks>
/// <para>
/// The Basic Encoding Rules (BER) format allows encoding using so called "constructed form",
/// which DER and CER formats forbid allowing only "primitive form".
/// </para><para>
/// This class always produces the constructed form with underlying segments
/// in an indefinite length array.  If the input wasn't the same, then this output
/// is not faithful reproduction.
/// </para>
/// <para>
/// See <see cref="Asn1OctetString"/> for X.690 encoding rules of OCTET-STRING objects.
/// </para>
/// </remarks>
public partial class BerOctetString : DerOctetString {
	internal override Asn1Object ToDERObject() => MakeDer();

	internal override Asn1Object ToDLObject() => MakeDL();

	public static readonly BerOctetString Empty = new BerOctetString(Asn1OctetString.EMPTY_OCTETS);

	public static BerOctetString FromContents(byte[] contents) {
		if (contents == null) {
			throw new System.ArgumentNullException(null, "'contents' cannot be null");
		}
		return InternalFromContents(contents);
	}

	public static BerOctetString FromContentsOptional(byte[] contents) {
		return contents == null ? null : InternalFromContents(contents);
	}

	public static BerOctetString WithContents(byte[] contents) {
		if (contents == null) {
			throw new System.ArgumentNullException(null, "'contents' cannot be null");
		}
		return InternalWithContents(contents);
	}

	public static BerOctetString WithContentsOptional(byte[] contents) {
		return contents == null ? null : InternalWithContents(contents);
	}

	/// <summary>Convert a vector of octet strings into a single byte string</summary>
	internal static byte[] FlattenOctetStrings(Asn1OctetString[] octetStrings) {
		int count = octetStrings.Length;
		switch (count) {
		case 0:
			return Asn1OctetString.EMPTY_OCTETS;
		case 1:
			return octetStrings[0].@string;
		default:
			{
				int totalOctets = 0;
				for (int i = 0; i < count; ++i) {
					totalOctets += octetStrings[i].@string.Length;
				}
				byte[] @string = new byte[totalOctets];
				for (int i = 0, pos = 0; i < count; ++i) {
					byte[] octets = octetStrings[i].@string;
					JavaSystem.Arraycopy(octets, 0, @string, pos, octets.Length);
					pos += octets.Length;
				}
				//            assert pos == totalOctets;
				return @string;
			}
		}
	}

	internal static BerOctetString InternalFromContents(byte[] contents) {
		return contents.Length < 1 ? Empty : new BerOctetString(Arrays.Clone(contents));
	}

	internal static BerOctetString InternalWithContents(byte[] contents) {
		return contents.Length < 1 ? Empty : new BerOctetString(contents);
	}

	private const int DEFAULT_SEGMENT_LIMIT = 1000;

	private readonly int segmentLimit;

	private readonly Asn1OctetString[] elements;

	/// <summary>Create an OCTET-STRING object from a byte[]</summary>
	/// <param name="string">the octets making up the octet string.</param>
	public BerOctetString(byte[] @string) : this(@string, DEFAULT_SEGMENT_LIMIT) {
	}

	/// <summary>
	/// Multiple <see cref="Asn1OctetString"/> data blocks are input,
	/// the result is constructed form.
	/// </summary>
	/// <param name="elements">an array of OCTET STRING to construct the BER OCTET STRING from.</param>
	public BerOctetString(Asn1OctetString[] elements) : this(elements, DEFAULT_SEGMENT_LIMIT) {
	}

	/// <summary>Create an OCTET-STRING object from a byte[]</summary>
	/// <param name="string">the octets making up the octet string.</param>
	/// <param name="segmentLimit">the number of octets stored in each DER encoded component OCTET STRING.</param>
	public BerOctetString(byte[] @string, int segmentLimit) : this(@string, null, segmentLimit) {
	}

	/// <summary>
	/// Multiple <see cref="Asn1OctetString"/> data blocks are input,
	/// the result is constructed form.
	/// </summary>
	/// <param name="elements">an array of OCTET STRING to construct the BER OCTET STRING from.</param>
	/// <param name="segmentLimit">the number of octets stored in each DER encoded component OCTET STRING.</param>
	public BerOctetString(Asn1OctetString[] elements, int segmentLimit) : this(FlattenOctetStrings(elements), elements, segmentLimit) {
	}

	private BerOctetString(byte[] @string, Asn1OctetString[] elements, int segmentLimit) : base(@string) {
		if (segmentLimit < 1) {
			throw new System.ArgumentException("'segmentLimit' must be at least 1");
		}
		this.elements = elements;
		this.segmentLimit = segmentLimit;
	}

	internal override bool EncodeConstructed() {
		return true;
	}

	internal override int EncodedLength(bool withTag) {
		int totalLength = withTag ? 4 : 3;
		if (null != elements) {
			for (int i = 0; i < elements.Length; ++i) {
				totalLength += elements[i].EncodedLength(true);
			}
		}
		else {
			int fullSegments = @string.Length / segmentLimit;
			totalLength += fullSegments * DerOctetString.EncodedLength(true, segmentLimit);
			int lastSegmentLength = @string.Length - (fullSegments * segmentLimit);
			if (lastSegmentLength > 0) {
				totalLength += DerOctetString.EncodedLength(true, lastSegmentLength);
			}
		}
		return totalLength;
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		@out.WriteIdentifier(withTag, IBerTags.Constructed | IBerTags.OctetString);
		@out.Write(0x80);
		if (null != elements) {
			@out.WritePrimitives(elements);
		}
		else {
			int pos = 0;
			while (pos < @string.Length) {
				int segmentLength = JavaMath.Min(@string.Length - pos, segmentLimit);
				DerOctetString.Encode(@out, true, @string, pos, segmentLength);
				pos += segmentLength;
			}
		}
		@out.Write(0x00);
		@out.Write(0x00);
	}
}
