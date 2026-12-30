namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using ISigner = Org.BouncyCastle.Crypto.ISigner;

internal partial class SignerOutputStream : OutputStream {
	private ISigner sig;

	internal SignerOutputStream(ISigner sig) {
		this.sig = sig;
	}

	public override void Write(byte[] bytes, int off, int len) {
		sig.BlockUpdate(bytes, off, len);
	}

	public override void Write(byte[] bytes) {
		sig.BlockUpdate(bytes, 0, bytes.Length);
	}

	public override void Write(int b) {
		sig.Update((byte)b);
	}
}
