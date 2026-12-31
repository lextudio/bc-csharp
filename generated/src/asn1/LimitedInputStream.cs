namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;

/// <summary>Internal use stream that allows reading of a limited number of bytes from a wrapped stream.</summary>
internal abstract partial class LimitedInputStream : InputStream {
	protected readonly InputStream m_in;

	private int m_limit;

	internal LimitedInputStream(System.IO.Stream @in, int limit) {
		InputStream in_ = Org.BouncyCastle.Sharpen.InputStream.From(@in);
		this.m_in = in_;
		this.m_limit = limit;
	}

	internal virtual int Limit {
		get {
			return m_limit;
		}
	}

	protected virtual void SetParentEofDetect(bool on) {
		if (m_in is IndefiniteLengthInputStream) {
			((IndefiniteLengthInputStream)m_in).SetEofOn00(on);
		}
	}
}
