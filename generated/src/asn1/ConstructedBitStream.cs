namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

internal partial class ConstructedBitStream : InputStream {
	private readonly Asn1StreamParser m_parser;

	private readonly bool m_octetAligned;

	private bool m_first = true;

	private int m_padBits = 0;

	private IAsn1BitStringParser m_currentParser;

	private InputStream m_currentStream;

	internal ConstructedBitStream(Asn1StreamParser parser, bool octetAligned) {
		m_parser = parser;
		m_octetAligned = octetAligned;
	}

	internal virtual int PadBits {
		get {
			return m_padBits;
		}
	}

	public override int ReadInto(byte[] b, int off, int len) {
		if (m_currentStream == null) {
			if (!m_first) {
				return -1;
			}
			m_currentParser = GetNextParser();
			if (m_currentParser == null) {
				return -1;
			}
			m_first = false;
			m_currentStream = Org.BouncyCastle.Sharpen.InputStream.From(m_currentParser.GetBitStream());
		}
		int totalRead = 0;
		for (; ; ) {
			int numRead = m_currentStream.ReadInto(b, off + totalRead, len - totalRead);
			if (numRead >= 0) {
				totalRead += numRead;
				if (totalRead == len) {
					return totalRead;
				}
			}
			else {
				m_padBits = m_currentParser.PadBits;
				m_currentParser = GetNextParser();
				if (m_currentParser == null) {
					m_currentStream = null;
					return totalRead < 1 ? -1 : totalRead;
				}
				m_currentStream = Org.BouncyCastle.Sharpen.InputStream.From(m_currentParser.GetBitStream());
			}
		}
	}

	public override int Read() {
		if (m_currentStream == null) {
			if (!m_first) {
				return -1;
			}
			m_currentParser = GetNextParser();
			if (m_currentParser == null) {
				return -1;
			}
			m_first = false;
			m_currentStream = Org.BouncyCastle.Sharpen.InputStream.From(m_currentParser.GetBitStream());
		}
		for (; ; ) {
			int b = m_currentStream.Read();
			if (b >= 0) {
				return b;
			}
			m_padBits = m_currentParser.PadBits;
			m_currentParser = GetNextParser();
			if (m_currentParser == null) {
				m_currentStream = null;
				return -1;
			}
			m_currentStream = Org.BouncyCastle.Sharpen.InputStream.From(m_currentParser.GetBitStream());
		}
	}

	private IAsn1BitStringParser GetNextParser() {
		IAsn1Convertible asn1Obj = m_parser.ReadObject();
		if (asn1Obj == null) {
			if (m_octetAligned && m_padBits != 0) {
				throw new System.IO.IOException("expected octet-aligned bitstring, but found padBits: " + m_padBits);
			}
			return null;
		}
		if (asn1Obj is IAsn1BitStringParser) {
			if (m_padBits != 0) {
				throw new System.IO.IOException("only the last nested bitstring can have padding");
			}
			return (IAsn1BitStringParser)asn1Obj;
		}
		throw new System.IO.IOException("unknown object encountered: " + asn1Obj.GetType());
	}
}
