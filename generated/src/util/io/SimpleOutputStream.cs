namespace Org.BouncyCastle.Utilities.IO;

using Org.BouncyCastle.Sharpen;

public abstract partial class SimpleOutputStream : OutputStream {
	public override void Close() {
	}

	public override void Flush() {
	}

	public override void Write(int b) {
		byte[] buf = new byte[] { (byte)b };
		Write(buf, 0, 1);
	}
}
