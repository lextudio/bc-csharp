namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Parser for a DL encoded BIT STRING.</summary>
public partial class DLBitStringParser : IAsn1BitStringParser {
	private readonly DefiniteLengthInputStream m_stream;

	private int m_padBits = 0;

	internal DLBitStringParser(DefiniteLengthInputStream stream) {
		this.m_stream = stream;
	}

	public virtual System.IO.Stream GetBitStream() {
		return Org.BouncyCastle.Sharpen.InputStream.From(GetBitStream(false));
	}

	public virtual System.IO.Stream GetOctetStream() {
		return Org.BouncyCastle.Sharpen.InputStream.From(GetBitStream(true));
	}

	public virtual int PadBits {
		get {
			return m_padBits;
		}
	}

	public virtual Asn1Object GetLoadedObject() {
		try {
			return DerBitString.CreatePrimitive(m_stream.ToByteArray());
		}
		catch (System.ArgumentException e) {
			throw new Asn1Exception(e.Message, e);
		}
	}

	public virtual Asn1Object ToAsn1Object() {
		try {
			return GetLoadedObject();
		}
		catch (System.IO.IOException e) {
			throw new Asn1ParsingException("IOException converting stream to byte array: " + e.Message, e);
		}
	}

	private System.IO.Stream GetBitStream(bool octetAligned) {
		int length = m_stream.Remaining;
		if (length < 1) {
			throw new Asn1Exception("content octets cannot be empty");
		}
		m_padBits = m_stream.Read();
		if (m_padBits > 0) {
			if (length < 2) {
				throw new Asn1Exception("zero length data with non-zero pad bits");
			}
			if (m_padBits > 7) {
				throw new Asn1Exception("pad bits cannot be greater than 7 or less than 0");
			}
			if (octetAligned) {
				throw new System.IO.IOException("expected octet-aligned bitstring, but found padBits: " + m_padBits);
			}
		}
		return m_stream;
	}
}
