namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>A queue for bytes. This file could be more optimized.</summary>
public partial class ByteQueue {
	/// <returns>The smallest number which can be written as 2^x which is bigger than i.</returns>
	public static int NextTwoPow(int i) {
		/*
		 * This code is based of a lot of code I found on the Internet which mostly
		 * referenced a book called "Hacking delight".
		 */
		i |= (i >> 1);
		i |= (i >> 2);
		i |= (i >> 4);
		i |= (i >> 8);
		i |= (i >> 16);
		return i + 1;
	}

	/// <summary>The buffer where we store our data.</summary>
	private byte[] databuf;

	/// <summary>How many bytes at the beginning of the buffer are skipped.</summary>
	private int skipped = 0;

	/// <summary>How many bytes in the buffer are valid data.</summary>
	private int available = 0;

	private bool readOnlyBuf = false;

	public ByteQueue() : this(0) {
	}

	public ByteQueue(int capacity) {
		databuf = capacity == 0 ? TlsUtilities.EmptyBytes : new byte[capacity];
	}

	public ByteQueue(byte[] buf, int off, int len) {
		this.databuf = buf;
		this.skipped = off;
		this.available = len;
		this.readOnlyBuf = true;
	}

	/// <summary>Add some data to our buffer.</summary>
	/// <param name="buf">A byte-array to read data from.</param>
	/// <param name="off">How many bytes to skip at the beginning of the array.</param>
	/// <param name="len">How many bytes to read from the array.</param>
	public virtual void AddData(byte[] buf, int off, int len) {
		if (readOnlyBuf) {
			throw new System.InvalidOperationException("Cannot add data to read-only buffer");
		}
		if (available == 0) {
			if (len > databuf.Length) {
				int desiredSize = NextTwoPow(len | 256);
				databuf = new byte[desiredSize];
			}
			skipped = 0;
		}
		else if ((skipped + available + len) > databuf.Length) {
			int desiredSize = NextTwoPow(available + len);
			if (desiredSize > databuf.Length) {
				byte[] tmp = new byte[desiredSize];
				JavaSystem.Arraycopy(databuf, skipped, tmp, 0, available);
				databuf = tmp;
			}
			else {
				JavaSystem.Arraycopy(databuf, skipped, databuf, 0, available);
			}
			skipped = 0;
		}
		JavaSystem.Arraycopy(buf, off, databuf, skipped + available, len);
		available += len;
	}

	/// <returns>The number of bytes which are available in this buffer.</returns>
	public virtual int Available {
		get {
			return available;
		}
	}

	/// <summary>Copy some bytes from the beginning of the data to the provided <c>OutputStream</c>.</summary>
	/// <param name="output">The <c>OutputStream</c> to copy the bytes to.</param>
	/// <param name="length">How many bytes to copy.</param>
	public virtual void CopyTo(System.IO.Stream output, int length) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		if (length > available) {
			throw new System.InvalidOperationException("Cannot copy " + length + " bytes, only got " + available);
		}
		output_.Write(databuf, skipped, length);
	}

	/// <summary>Read data from the buffer.</summary>
	/// <param name="buf">The buffer where the read data will be copied to.</param>
	/// <param name="offset">How many bytes to skip at the beginning of buf.</param>
	/// <param name="len">How many bytes to read at all.</param>
	/// <param name="skip">How many bytes from our data to skip.</param>
	public virtual void Read(byte[] buf, int offset, int len, int skip) {
		if ((buf.Length - offset) < len) {
			throw new System.ArgumentException("Buffer size of " + buf.Length + " is too small for a read of " + len + " bytes");
		}
		if ((available - skip) < len) {
			throw new System.InvalidOperationException("Not enough data to read");
		}
		JavaSystem.Arraycopy(databuf, skipped + skip, buf, offset, len);
	}

	/// <summary>Read data from the buffer.</summary>
	/// <param name="buf">The <c>ByteBuffer</c> where the read data will be copied to.</param>
	/// <param name="len">How many bytes to read at all.</param>
	/// <param name="skip">How many bytes from our data to skip.</param>
	public virtual void Read(ByteBuffer buf, int len, int skip) {
		int remaining = buf.Remaining();
		if (remaining < len) {
			throw new System.ArgumentException("Buffer size of " + remaining + " is too small for a read of " + len + " bytes");
		}
		if ((available - skip) < len) {
			throw new System.InvalidOperationException("Not enough data to read");
		}
		buf.Put(databuf, skipped + skip, len);
	}

	/// <summary>Return a <see cref="HandshakeMessageInput"/> over some bytes at the beginning of the data.</summary>
	/// <param name="length">How many bytes will be readable.</param>
	/// <returns>A <see cref="HandshakeMessageInput"/> over the data.</returns>
	internal virtual HandshakeMessageInput ReadHandshakeMessage(int length) {
		if (length > available) {
			throw new System.InvalidOperationException("Cannot read " + length + " bytes, only got " + available);
		}
		int position = skipped;
		available -= length;
		skipped += length;
		return new HandshakeMessageInput(databuf, position, length);
	}

	public virtual int ReadInt32() {
		if (available < 4) {
			throw new System.InvalidOperationException("Not enough data to read");
		}
		return TlsUtilities.ReadInt32(databuf, skipped);
	}

	public virtual short ReadUint8(int skip) {
		if (available < skip + 1) {
			throw new System.InvalidOperationException("Not enough data to read");
		}
		return TlsUtilities.ReadUint8(databuf, skipped + skip);
	}

	public virtual int ReadUint16(int skip) {
		if (available < skip + 2) {
			throw new System.InvalidOperationException("Not enough data to read");
		}
		return TlsUtilities.ReadUint16(databuf, skipped + skip);
	}

	/// <summary>Remove some bytes from our data from the beginning.</summary>
	/// <param name="i">How many bytes to remove.</param>
	public virtual void RemoveData(int i) {
		if (i > available) {
			throw new System.InvalidOperationException("Cannot remove " + i + " bytes, only got " + available);
		}
		/*
		 * Skip the data.
		 */
		available -= i;
		skipped += i;
	}

	/// <summary>Remove data from the buffer.</summary>
	/// <param name="buf">The buffer where the removed data will be copied to.</param>
	/// <param name="off">How many bytes to skip at the beginning of buf.</param>
	/// <param name="len">How many bytes to read at all.</param>
	/// <param name="skip">How many bytes from our data to skip.</param>
	public virtual void RemoveData(byte[] buf, int off, int len, int skip) {
		Read(buf, off, len, skip);
		RemoveData(skip + len);
	}

	/// <summary>Remove data from the buffer.</summary>
	/// <param name="buf">The <c>ByteBuffer</c> where the removed data will be copied to.</param>
	/// <param name="len">How many bytes to read at all.</param>
	/// <param name="skip">How many bytes from our data to skip.</param>
	public virtual void RemoveData(ByteBuffer buf, int len, int skip) {
		Read(buf, len, skip);
		RemoveData(skip + len);
	}

	public virtual byte[] RemoveData(int len, int skip) {
		byte[] buf = new byte[len];
		RemoveData(buf, 0, len, skip);
		return buf;
	}

	public virtual void Shrink() {
		if (available == 0) {
			databuf = TlsUtilities.EmptyBytes;
			skipped = 0;
		}
		else {
			int desiredSize = NextTwoPow(available);
			if (desiredSize < databuf.Length) {
				byte[] tmp = new byte[desiredSize];
				JavaSystem.Arraycopy(databuf, skipped, tmp, 0, available);
				databuf = tmp;
				skipped = 0;
			}
		}
	}
}
