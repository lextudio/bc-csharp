namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/// <summary>InputStream based on a ByteQueue implementation.</summary>
public partial class ByteQueueInputStream : InputStream {
	private ByteQueue buffer;

	public ByteQueueInputStream() {
		buffer = new ByteQueue();
	}

	public virtual void AddBytes(byte[] buf) {
		buffer.AddData(buf, 0, buf.Length);
	}

	public virtual void AddBytes(byte[] buf, int bufOff, int bufLen) {
		buffer.AddData(buf, bufOff, bufLen);
	}

	public virtual int Peek(byte[] buf) {
		int bytesToRead = JavaMath.Min(buffer.Available, buf.Length);
		buffer.Read(buf, 0, bytesToRead, 0);
		return bytesToRead;
	}

	public override int Read() {
		if (buffer.Available == 0) {
			return -1;
		}
		return buffer.RemoveData(1, 0)[0] & 0xFF;
	}

	public override int ReadInto(byte[] b) {
		return ReadInto(b, 0, b.Length);
	}

	public override int ReadInto(byte[] b, int off, int len) {
		int bytesToRead = JavaMath.Min(buffer.Available, len);
		buffer.RemoveData(b, off, bytesToRead, 0);
		return bytesToRead;
	}

	public override long Skip(long n) {
		int bytesToRemove = JavaMath.Min((int)n, buffer.Available);
		buffer.RemoveData(bytesToRemove);
		return bytesToRemove;
	}

	public new virtual int Available => buffer.Available;

	public override void Close() {
	}
}
