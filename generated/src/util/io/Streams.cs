namespace Org.BouncyCastle.Utilities.IO;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>Utility methods to assist with stream processing.</summary>
public sealed partial class Streams {
	private static int BUFFER_SIZE = 4096;

	/// <summary>Read stream till EOF is encountered.</summary>
	/// <param name="inStr">stream to be emptied.</param>
	/// <remarks>Throws <c>IOException</c> in case of underlying IOException.</remarks>
	public static void Drain(System.IO.Stream inStr) {
		InputStream inStr_ = Org.BouncyCastle.Sharpen.InputStream.From(inStr);
		byte[] bs = new byte[BUFFER_SIZE];
		while (inStr_.ReadInto(bs, 0, bs.Length) >= 0) {
		}
	}

	/// <summary>Write the full contents of inStr to the destination stream outStr.</summary>
	/// <param name="inStr">source input stream.</param>
	/// <param name="outStr">destination output stream.</param>
	/// <remarks>Throws <c>IOException</c> in case of underlying IOException.</remarks>
	public static void PipeAll(System.IO.Stream inStr, System.IO.Stream outStr) {
		InputStream inStr_ = Org.BouncyCastle.Sharpen.InputStream.From(inStr);
		OutputStream outStr_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStr);
		PipeAll(inStr_, outStr_, BUFFER_SIZE);
	}

	/// <summary>Write the full contents of inStr to the destination stream outStr.</summary>
	/// <param name="inStr">source input stream.</param>
	/// <param name="outStr">destination output stream.</param>
	/// <param name="bufferSize">the size of temporary buffer to use.</param>
	/// <remarks>Throws <c>IOException</c> in case of underlying IOException.</remarks>
	public static void PipeAll(System.IO.Stream inStr, System.IO.Stream outStr, int bufferSize) {
		InputStream inStr_ = Org.BouncyCastle.Sharpen.InputStream.From(inStr);
		OutputStream outStr_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStr);
		byte[] bs = new byte[bufferSize];
		int numRead;
		while ((numRead = inStr_.ReadInto(bs, 0, bs.Length)) >= 0) {
			outStr_.Write(bs, 0, numRead);
		}
	}

	/// <summary>Write up to limit bytes of data from inStr to the destination stream outStr.</summary>
	/// <param name="inStr">source input stream.</param>
	/// <param name="limit">the maximum number of bytes allowed to be read.</param>
	/// <param name="outStr">destination output stream.</param>
	/// <remarks>
	/// Throws <c>IOException</c> in case of underlying IOException, or if limit is reached on inStr still has data in it.
	/// </remarks>
	public static long PipeAllLimited(System.IO.Stream inStr, long limit, System.IO.Stream outStr) {
		InputStream inStr_ = Org.BouncyCastle.Sharpen.InputStream.From(inStr);
		OutputStream outStr_ = Org.BouncyCastle.Sharpen.OutputStream.From(outStr);
		long total = 0;
		byte[] bs = new byte[BUFFER_SIZE];
		int numRead;
		while ((numRead = inStr_.ReadInto(bs, 0, bs.Length)) >= 0) {
			if ((limit - total) < numRead) {
				throw new StreamOverflowException("Data Overflow");
			}
			total += numRead;
			outStr_.Write(bs, 0, numRead);
		}
		return total;
	}

	/// <summary>Read stream fully, returning contents in a byte array.</summary>
	/// <param name="inStr">stream to be read.</param>
	/// <returns>a byte array representing the contents of inStr.</returns>
	/// <remarks>Throws <c>IOException</c> in case of underlying IOException.</remarks>
	public static byte[] ReadAll(System.IO.Stream inStr) {
		InputStream inStr_ = Org.BouncyCastle.Sharpen.InputStream.From(inStr);
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		PipeAll(inStr_, buf);
		return buf.ToByteArray();
	}

	/// <summary>
	/// Read from inStr up to a maximum number of bytes, throwing an exception if more the maximum amount
	/// of requested data is available.
	/// </summary>
	/// <param name="inStr">stream to be read.</param>
	/// <param name="limit">maximum number of bytes that can be read.</param>
	/// <returns>a byte array representing the contents of inStr.</returns>
	/// <remarks>
	/// Throws <c>IOException</c> in case of underlying IOException, or if limit is reached on inStr still has data in it.
	/// </remarks>
	public static byte[] ReadAllLimited(System.IO.Stream inStr, int limit) {
		InputStream inStr_ = Org.BouncyCastle.Sharpen.InputStream.From(inStr);
		ByteArrayOutputStream buf = new ByteArrayOutputStream();
		PipeAllLimited(inStr_, limit, buf);
		return buf.ToByteArray();
	}

	/// <summary>Fully read in buf's length in data, or up to EOF, whichever occurs first,</summary>
	/// <param name="inStr">the stream to be read.</param>
	/// <param name="buf">the buffer to be read into.</param>
	/// <returns>the number of bytes read into the buffer.</returns>
	/// <remarks>Throws <c>IOException</c> in case of underlying IOException.</remarks>
	public static int ReadFully(System.IO.Stream inStr, byte[] buf) {
		InputStream inStr_ = Org.BouncyCastle.Sharpen.InputStream.From(inStr);
		return ReadFully(inStr_, buf, 0, buf.Length);
	}

	/// <summary>Fully read in len's bytes of data into buf, or up to EOF, whichever occurs first,</summary>
	/// <param name="inStr">the stream to be read.</param>
	/// <param name="buf">the buffer to be read into.</param>
	/// <param name="off">offset into buf to start putting bytes into.</param>
	/// <param name="len">the number of bytes to be read.</param>
	/// <returns>the number of bytes read into the buffer.</returns>
	/// <remarks>Throws <c>IOException</c> in case of underlying IOException.</remarks>
	public static int ReadFully(System.IO.Stream inStr, byte[] buf, int off, int len) {
		InputStream inStr_ = Org.BouncyCastle.Sharpen.InputStream.From(inStr);
		int totalRead = 0;
		while (totalRead < len) {
			int numRead = inStr_.ReadInto(buf, off + totalRead, len - totalRead);
			if (numRead < 0) {
				break;
			}
			totalRead += numRead;
		}
		return totalRead;
	}

	/// <summary>
	/// Chunk size for the incremental reader in <see cref="Streams.ReadLenBytesFully"/>: 64 KiB, a power
	/// of two with headroom under every collector's large-object line - G1 treats an object of half a region
	/// or more as humongous (512 KiB at the 1 MiB minimum region size), ZGC's small pages take objects up to
	/// 256 KiB, and Shenandoah's smallest region is 256 KiB. A byte[] also carries a header, so a payload of
	/// exactly one of those sizes would already cross it.
	/// </summary>
	private const int ROPE_CHUNK_SIZE = 1 << 16;

	/// <summary>
	/// Safety fraction for the incremental reader, as a shift: a quarter of the data must arrive before the
	/// full-length allocation, which bounds the bytes allocated at five times the bytes delivered.
	/// </summary>
	private const int ROPE_SHIFT = 2;

	/// <summary>Read exactly <c>len</c> bytes from <c>inStr</c> and return them as a newly allocated array.</summary>
	/// <param name="inStr">the stream to read from.</param>
	/// <param name="len">the exact number of bytes to read.</param>
	/// <returns>a <c>byte[len]</c> containing the bytes read.</returns>
	/// <remarks>
	/// <para>
	/// Unlike <c>new byte[len]</c> followed by <see cref="Streams.ReadFully"/>, the full-length
	/// array is not allocated until the stream has actually delivered a quarter of the declared length, so
	/// a caller passing an untrusted (possibly hostile) length cannot drive a large allocation from a short
	/// input: a stream that ends before <c>len</c> bytes have been read fails with an <c>EOFException</c>,
	/// having caused at most five times the delivered bytes plus 128 KiB to be allocated.
	/// </para><para>
	/// Lengths up to 128 KiB are allocated up front and read directly. Above that, the first quarter of the
	/// data is read into a rope of 64 KiB chunks, each allocated just ahead of its own fill; the result is
	/// then allocated once, the chunks copied into it and the remainder read directly into it. The only
	/// intermediate arrays are the chunks, so a read leaves no large-object garbage behind - a geometrically
	/// grown single buffer would instead leave one humongous array per doubling on G1 and the other region
	/// based collectors. The chunks are fresh zeroed arrays that are never reused: the stream is handed a
	/// reference to each of them, so pooling would not be hygienic.</para><para>Throws <c>EOFException</c> if the stream ends before <c>len</c> bytes are available.</para><para>Throws <c>IOException</c> on an underlying read error.</para><para>Throws <c>IllegalArgumentException</c> if <c>len</c> is negative.</para>
	/// </remarks>
	public static byte[] ReadLenBytesFully(InputStream inStr, int len) {
		if (len < 0) {
			throw new System.ArgumentException("len cannot be negative");
		}
		// Small lengths are read directly: the up-front allocation is bounded by the cutoff, and a rope
		// phase would cost an extra allocation and copy to defer at most that much.
		if (len <= 2 * ROPE_CHUNK_SIZE) {
			byte[] bytes = new byte[len];
			ReadFullyOrThrow(inStr, bytes, 0, len);
			return bytes;
		}
		// The chunk count is known up front (bounded at 8192 references for any int length), so the rope
		// can be a plain array rather than a growing list.
		int threshold = len >> ROPE_SHIFT;
		byte[][] chunks = new byte[(threshold + ROPE_CHUNK_SIZE - 1) / ROPE_CHUNK_SIZE][];
		int received = 0;
		for (int i = 0; received < threshold; ++i) {
			// The last rope chunk is capped so that the rope phase ends exactly at the threshold; the total
			// allocation is then (1 + 1/4) len for every length above the cutoff.
			int chunkSize = JavaMath.Min(ROPE_CHUNK_SIZE, threshold - received);
			byte[] chunk = new byte[chunkSize];
			ReadFullyOrThrow(inStr, chunk, 0, chunkSize);
			chunks[i] = chunk;
			received += chunkSize;
		}
		byte[] result = new byte[len];
		// Copy the chunks in first, while they are still cache-warm and before the remainder read can stall.
		int pos = 0;
		for (int i = 0; i < chunks.Length; ++i) {
			byte[] chunk = chunks[i];
			JavaSystem.Arraycopy(chunk, 0, result, pos, chunk.Length);
			pos += chunk.Length;
		}
		ReadFullyOrThrow(inStr, result, received, len - received);
		return result;
	}

	private static void ReadFullyOrThrow(InputStream inStr, byte[] buf, int off, int len) {
		while (len > 0) {
			int numRead = inStr.ReadInto(buf, off, len);
			if (numRead < 0) {
				throw new System.IO.EndOfStreamException("premature end of stream");
			}
			off += numRead;
			len -= numRead;
		}
	}

	public static void ValidateBufferArguments(byte[] buf, int off, int len) {
		Arrays.ValidateSegment(buf, off, len);
	}

	public static void WriteBufTo(ByteArrayOutputStream buf, OutputStream output) {
		buf.WriteTo(output);
	}
}
