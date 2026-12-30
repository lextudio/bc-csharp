namespace Org.BouncyCastle.Utilities.IO;

using Org.BouncyCastle.Sharpen;

public partial class LimitedBuffer : OutputStream {
	private readonly byte[] buf;

	private int count;

	public LimitedBuffer(int limit) {
		buf = new byte[limit];
		count = 0;
	}

	public virtual int CopyTo(byte[] b, int off) {
		JavaSystem.Arraycopy(buf, 0, b, off, count);
		return count;
	}

	public virtual int Limit {
		get {
			return buf.Length;
		}
	}

	public virtual void Reset() {
		count = 0;
	}

	public virtual int Count {
		get {
			return count;
		}
	}

	public override void Write(int b) {
		buf[count++] = (byte)b;
	}

	public override void Write(byte[] b) {
		JavaSystem.Arraycopy(b, 0, buf, count, b.Length);
		count += b.Length;
	}

	public override void Write(byte[] b, int off, int len) {
		JavaSystem.Arraycopy(b, off, buf, count, len);
		count += len;
	}
}
