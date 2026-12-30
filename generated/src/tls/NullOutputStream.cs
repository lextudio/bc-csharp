namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;

internal partial class NullOutputStream : OutputStream {
	internal static readonly NullOutputStream INSTANCE = new NullOutputStream();

	private NullOutputStream() {
	}

	public override void Write(byte[] buf) {
	}

	public override void Write(byte[] buf, int off, int len) {
	}

	public override void Write(int b) {
	}
}
