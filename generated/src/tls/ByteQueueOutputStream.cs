namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

/*
 * OutputStream based on a ByteQueue implementation.
 */
public partial class ByteQueueOutputStream : OutputStream {
	private ByteQueue buffer;

	public ByteQueueOutputStream() {
		buffer = new ByteQueue();
	}

	public virtual ByteQueue Buffer {
		get {
			return buffer;
		}
	}

	public override void Write(int b) {
		buffer.AddData(new byte[] { (byte)b }, 0, 1);
	}

	public override void Write(byte[] b, int off, int len) {
		buffer.AddData(b, off, len);
	}
}
