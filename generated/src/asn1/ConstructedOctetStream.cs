namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

internal partial class ConstructedOctetStream : InputStream {
	private readonly Asn1StreamParser m_parser;

	private bool m_first = true;

	private InputStream m_currentStream;

	internal ConstructedOctetStream(Asn1StreamParser parser) {
		m_parser = parser;
	}

	public override int ReadInto(byte[] b, int off, int len) {
		if (m_currentStream == null) {
			if (!m_first) {
				return -1;
			}
			IAsn1OctetStringParser next = GetNextParser();
			if (next == null) {
				return -1;
			}
			m_first = false;
			m_currentStream = Org.BouncyCastle.Sharpen.InputStream.From(next.OctetStream);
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
				IAsn1OctetStringParser next = GetNextParser();
				if (next == null) {
					m_currentStream = null;
					return totalRead < 1 ? -1 : totalRead;
				}
				m_currentStream = Org.BouncyCastle.Sharpen.InputStream.From(next.OctetStream);
			}
		}
	}

	public override int Read() {
		if (m_currentStream == null) {
			if (!m_first) {
				return -1;
			}
			IAsn1OctetStringParser next = GetNextParser();
			if (next == null) {
				return -1;
			}
			m_first = false;
			m_currentStream = Org.BouncyCastle.Sharpen.InputStream.From(next.OctetStream);
		}
		for (; ; ) {
			int b = m_currentStream.Read();
			if (b >= 0) {
				return b;
			}
			IAsn1OctetStringParser next = GetNextParser();
			if (next == null) {
				m_currentStream = null;
				return -1;
			}
			m_currentStream = Org.BouncyCastle.Sharpen.InputStream.From(next.OctetStream);
		}
	}

	private IAsn1OctetStringParser GetNextParser() {
		IAsn1Convertible asn1Obj = m_parser.ReadObject();
		if (asn1Obj == null) {
			return null;
		}
		if (asn1Obj is IAsn1OctetStringParser) {
			return (IAsn1OctetStringParser)asn1Obj;
		}
		throw new System.IO.IOException("unknown object encountered: " + asn1Obj.GetType());
	}
}
