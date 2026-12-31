namespace Org.BouncyCastle.Crypto.Io;

using Org.BouncyCastle.Sharpen;
using ISigner = Org.BouncyCastle.Crypto.ISigner;

public partial class SignerOutputStream : OutputStream {
	protected ISigner signer;

	public SignerOutputStream(ISigner Signer) {
		this.signer = Signer;
	}

	public override void Write(int b) {
		signer.Update((byte)b);
	}

	public override void Write(byte[] b, int off, int len) {
		signer.BlockUpdate(b, off, len);
	}

	public virtual ISigner Signer {
		get {
			return signer;
		}
	}
}
