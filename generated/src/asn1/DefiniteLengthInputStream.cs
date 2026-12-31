namespace Org.BouncyCastle.Asn1;

using Org.BouncyCastle.Sharpen;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

/// <summary>Parse data stream of expected ASN.1 data expecting definite-length encoding..</summary>
internal partial class DefiniteLengthInputStream : LimitedInputStream {
	private static readonly byte[] EmptyBytes = new byte[0];

	private readonly long m_originalLength;

	private long m_remaining;

	internal DefiniteLengthInputStream(InputStream @in, long length, int limit) : base(@in, limit) {
		if (length <= 0) {
			if (length < 0) {
				throw new System.ArgumentException("negative lengths not allowed");
			}
			SetParentEofDetect(true);
		}
		this.m_originalLength = length;
		this.m_remaining = length;
	}

	/// <summary>
	/// Only valid on the materialization path, where lengths are bounded by
	/// what a Java array can hold; the streaming path uses
	/// <c>getLongRemaining()</c>.
	/// </summary>
	internal virtual int Remaining {
		get {
			if (m_remaining > Integer.MAX_VALUE) {
				throw new System.InvalidOperationException("definite-length too large for int: " + m_remaining);
			}
			return (int)m_remaining;
		}
	}

	internal virtual long GetLongRemaining() {
		return m_remaining;
	}

	public override int Read() {
		if (m_remaining == 0) {
			return -1;
		}
		int b = m_in.Read();
		if (b < 0) {
			throw new System.IO.EndOfStreamException("DEF length " + m_originalLength + " object truncated by " + m_remaining);
		}
		if (--m_remaining == 0) {
			SetParentEofDetect(true);
		}
		return b;
	}

	public override int ReadInto(byte[] buf, int off, int len) {
		if (m_remaining == 0) {
			return -1;
		}
		int toRead = (int)JavaMath.Min(len, m_remaining);
		int numRead = m_in.ReadInto(buf, off, toRead);
		if (numRead < 0) {
			throw new System.IO.EndOfStreamException("DEF length " + m_originalLength + " object truncated by " + m_remaining);
		}
		if ((m_remaining -= numRead) == 0) {
			SetParentEofDetect(true);
		}
		return numRead;
	}

	internal virtual void ReadAllIntoByteArray(byte[] buf) {
		if (m_remaining == 0) {
			return;
		}
		StreamUtil.CheckLength(m_remaining, (long)Limit);
		if (m_remaining > buf.Length) {
			throw new System.ArgumentException("buffer length insufficient for data");
		}
		if ((m_remaining -= Streams.ReadFully(m_in, buf, 0, (int)m_remaining)) != 0) {
			throw new System.IO.EndOfStreamException("DEF length " + m_originalLength + " object truncated by " + m_remaining);
		}
		SetParentEofDetect(true);
	}

	internal virtual byte[] ToByteArray() {
		if (m_remaining == 0) {
			return EmptyBytes;
		}
		StreamUtil.CheckLength(m_remaining, (long)Limit);
		// Read through this stream (not _in) so Streams.readLenBytesFully allocates as bytes actually
		// arrive - avoiding the eager new byte[_remaining] that let a short crafted header drive a
		// heap-sized allocation before any data was read (CWE-789) - while read(byte[], int, int)
		// above keeps the _remaining / parent-EOF bookkeeping and reports a truncated stream with the
		// established "DEF length ... object truncated by ..." EOFException.
		return Streams.ReadLenBytesFully(this, (int)m_remaining);
	}
}
