namespace Org.BouncyCastle.Utilities.IO;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/*
 * An output stream that buffers data to be feed into an encapsulated output stream.
 * <p>
 * The stream zeroes out the internal buffer on each flush.
 * </p>
 */
public partial class BufferingOutputStream : OutputStream {
	private readonly OutputStream other;

	private readonly byte[] buf;

	private int bufOff;

	/*
	 * Create a buffering stream with the default buffer size (4096).
	 *
	 * @param other output stream to be wrapped.
	 */
	public BufferingOutputStream(OutputStream other) {
		this.other = other;
		this.buf = new byte[4096];
	}

	/*
	 * Create a buffering stream with a specified buffer size.
	 *
	 * @param other output stream to be wrapped.
	 * @param bufferSize size in bytes for internal buffer.
	 */
	public BufferingOutputStream(OutputStream other, int bufferSize) {
		this.other = other;
		this.buf = new byte[bufferSize];
	}

	public override void Write(byte[] bytes, int offset, int len) {
		if (len < buf.Length - bufOff) {
			JavaSystem.Arraycopy(bytes, offset, buf, bufOff, len);
			bufOff += len;
		}
		else {
			int gap = buf.Length - bufOff;
			JavaSystem.Arraycopy(bytes, offset, buf, bufOff, gap);
			bufOff += gap;
			Flush();
			offset += gap;
			len -= gap;
			while (len >= buf.Length) {
				other.Write(bytes, offset, buf.Length);
				offset += buf.Length;
				len -= buf.Length;
			}
			if (len > 0) {
				JavaSystem.Arraycopy(bytes, offset, buf, bufOff, len);
				bufOff += len;
			}
		}
	}

	public override void Write(int b) {
		buf[bufOff++] = (byte)b;
		if (bufOff == buf.Length) {
			Flush();
		}
	}

	/*
	 * Flush the internal buffer to the encapsulated output stream. Zero the buffer contents when done.
	 *
	 * @throws IOException on error.
	 */
	public override void Flush() {
		other.Write(buf, 0, bufOff);
		bufOff = 0;
		Arrays.Fill(buf, unchecked((byte)(0)));
	}

	public override void Close() {
		Flush();
		other.Close();
	}
}
