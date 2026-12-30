namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

internal partial class IndefiniteLengthInputStream : LimitedInputStream {
	private int _b1;

	private int _b2;

	private bool _eofReached = false;

	private bool m_eofOn00 = true;

	internal IndefiniteLengthInputStream(System.IO.Stream @in, int limit) : base(Org.BouncyCastle.Sharpen.InputStream.From(@in), limit) {
		InputStream in_ = Org.BouncyCastle.Sharpen.InputStream.From(@in);
		_b1 = in_.Read();
		_b2 = in_.Read();
		if (_b2 < 0) {
			// Corrupted stream
			throw new System.IO.EndOfStreamException();
		}
		CheckForEof();
	}

	internal virtual void SetEofOn00(bool eofOn00) {
		m_eofOn00 = eofOn00;
		CheckForEof();
	}

	private bool CheckForEof() {
		if (!_eofReached && m_eofOn00 && (_b1 == 0x00 && _b2 == 0x00)) {
			_eofReached = true;
			SetParentEofDetect(true);
		}
		return _eofReached;
	}

	public override int ReadInto(byte[] b, int off, int len) {
		// Only use this optimisation if we aren't checking for 00
		if (m_eofOn00 || len < 3) {
			return base.ReadInto(b, off, len);
		}
		if (_eofReached) {
			return -1;
		}
		int numRead = m_in.ReadInto(b, off + 2, len - 2);
		if (numRead < 0) {
			// Corrupted stream
			throw new System.IO.EndOfStreamException();
		}
		b[off] = (byte)_b1;
		b[off + 1] = (byte)_b2;
		_b1 = m_in.Read();
		_b2 = m_in.Read();
		if (_b2 < 0) {
			// Corrupted stream
			throw new System.IO.EndOfStreamException();
		}
		return numRead + 2;
	}

	public override int Read() {
		if (CheckForEof()) {
			return -1;
		}
		int b = m_in.Read();
		if (b < 0) {
			// Corrupted stream
			throw new System.IO.EndOfStreamException();
		}
		int v = _b1;
		_b1 = _b2;
		_b2 = b;
		return v;
	}
}
