namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

public partial class BerBitString : DLBitString {
	private const int DEFAULT_SEGMENT_LIMIT = 1000;

	private readonly int segmentLimit;

	private readonly DerBitString[] elements;

	/// <summary>Convert a vector of bit strings into a single bit string</summary>
	internal static byte[] FlattenBitStrings(DerBitString[] bitStrings) {
		int count = bitStrings.Length;
		switch (count) {
		case 0:
			// No bits
			return DerBitString.EMPTY_OCTETS_CONTENTS;
		case 1:
			return bitStrings[0].contents;
		default:
			{
				int last = count - 1;
				int totalLength = 0;
				for (int i = 0; i < last; ++i) {
					byte[] elementContents = bitStrings[i].contents;
					if (elementContents[0] != 0) {
						throw new System.ArgumentException("only the last nested bitstring can have padding");
					}
					totalLength += elementContents.Length - 1;
				}
				// Last one can have padding
				byte[] lastElementContents = bitStrings[last].contents;
				byte padBits = lastElementContents[0];
				totalLength += lastElementContents.Length;
				byte[] contents = new byte[totalLength];
				contents[0] = padBits;
				int pos = 1;
				for (int i = 0; i < count; ++i) {
					byte[] elementContents = bitStrings[i].contents;
					int length = elementContents.Length - 1;
					JavaSystem.Arraycopy(elementContents, 1, contents, pos, length);
					pos += length;
				}
				//            assert pos == totalLength;
				return contents;
			}
		}
	}

	// each segment carries segmentLimit - 1 octets of data after its pad bits octet
	private static int CheckSegmentLimit(int segmentLimit) {
		if (segmentLimit < 2) {
			throw new System.ArgumentException("'segmentLimit' must be at least 2");
		}
		return segmentLimit;
	}

	public BerBitString(byte[] data) : this(data, 0) {
	}

	public BerBitString(byte data, int padBits) : base(data, padBits) {
		this.elements = null;
		this.segmentLimit = DEFAULT_SEGMENT_LIMIT;
	}

	public BerBitString(byte[] data, int padBits) : this(data, padBits, DEFAULT_SEGMENT_LIMIT) {
	}

	public BerBitString(byte[] data, int padBits, int segmentLimit) : base(data, padBits) {
		this.elements = null;
		this.segmentLimit = CheckSegmentLimit(segmentLimit);
	}

	public BerBitString(int namedBits) : base(namedBits) {
		this.elements = null;
		this.segmentLimit = DEFAULT_SEGMENT_LIMIT;
	}

	public BerBitString(Asn1Encodable obj) : this(obj.ToAsn1Object().GetEncoded(IAsn1Encoding.Der), 0) {
	}

	public BerBitString(DerBitString[] elements) : this(elements, DEFAULT_SEGMENT_LIMIT) {
	}

	public BerBitString(DerBitString[] elements, int segmentLimit) : base(FlattenBitStrings(elements), false) {
		this.elements = elements;
		this.segmentLimit = CheckSegmentLimit(segmentLimit);
	}

	internal BerBitString(byte[] contents, bool check) : base(contents, check) {
		this.elements = null;
		this.segmentLimit = DEFAULT_SEGMENT_LIMIT;
	}

	internal override bool EncodeConstructed() {
		return null != elements || contents.Length > segmentLimit;
	}

	internal override int EncodedLength(bool withTag) {
		if (!EncodeConstructed()) {
			return DLBitString.EncodedLength(withTag, contents.Length);
		}
		int totalLength = withTag ? 4 : 3;
		if (null != elements) {
			for (int i = 0; i < elements.Length; ++i) {
				totalLength += elements[i].EncodedLength(true);
			}
		}
		else if (contents.Length < 2) {
			// No bits
		}
		else {
			int extraSegments = (contents.Length - 2) / (segmentLimit - 1);
			totalLength += extraSegments * DLBitString.EncodedLength(true, segmentLimit);
			int lastSegmentLength = contents.Length - (extraSegments * (segmentLimit - 1));
			totalLength += DLBitString.EncodedLength(true, lastSegmentLength);
		}
		return totalLength;
	}

	internal override void Encode(Asn1OutputStream @out, bool withTag) {
		if (!EncodeConstructed()) {
			DLBitString.Encode(@out, withTag, contents, 0, contents.Length);
			return;
		}
		@out.WriteIdentifier(withTag, IBerTags.Constructed | IBerTags.BitString);
		@out.Write(0x80);
		if (null != elements) {
			@out.WritePrimitives(elements);
		}
		else if (contents.Length < 2) {
			// No bits
		}
		else {
			byte pad = contents[0];
			int length = contents.Length;
			int remaining = length - 1;
			int segmentLength = segmentLimit - 1;
			while (remaining > segmentLength) {
				DLBitString.Encode(@out, true, unchecked((byte)(0)), contents, length - remaining, segmentLength);
				remaining -= segmentLength;
			}
			DLBitString.Encode(@out, true, pad, contents, length - remaining, remaining);
		}
		@out.Write(0x00);
		@out.Write(0x00);
	}

	internal override Asn1Object ToDERObject() {
		return new DerBitString(contents, false);
	}

	internal override Asn1Object ToDLObject() {
		return new DLBitString(contents, false);
	}
}
