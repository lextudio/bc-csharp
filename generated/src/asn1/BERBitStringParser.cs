namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

/// <summary>A parser for indefinite-length BIT STRINGs.</summary>
public partial class BerBitStringParser : IAsn1BitStringParser {
	private readonly Asn1StreamParser m_parser;

	private ConstructedBitStream m_bitStream;

	internal BerBitStringParser(Asn1StreamParser parser) {
		this.m_parser = parser;
	}

	public virtual System.IO.Stream GetOctetStream() {
		this.m_bitStream = new ConstructedBitStream(m_parser, true);
		return m_bitStream;
	}

	public virtual System.IO.Stream GetBitStream() {
		this.m_bitStream = new ConstructedBitStream(m_parser, false);
		return m_bitStream;
	}

	public virtual int PadBits {
		get {
			return m_bitStream.PadBits;
		}
	}

	public virtual Asn1Object GetLoadedObject() {
		return Parse(m_parser);
	}

	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException e) {
			throw new Asn1ParsingException("IOException converting stream to byte array: " + e.Message, e);
		}
	}

	internal static BerBitString Parse(Asn1StreamParser sp) {
		ConstructedBitStream bitStream = new ConstructedBitStream(sp, false);
		byte[] data = Streams.ReadAll(bitStream);
		int padBits = bitStream.PadBits;
		return new BerBitString(data, padBits);
	}
}
