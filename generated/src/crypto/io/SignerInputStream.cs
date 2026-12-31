namespace Org.BouncyCastle.Crypto.Io;

using Org.BouncyCastle.Sharpen;
using ISigner = Org.BouncyCastle.Crypto.ISigner;

public partial class SignerInputStream : FilterInputStream {
	protected ISigner signer;

	public SignerInputStream(InputStream stream, ISigner signer) : base(stream) {
		this.signer = signer;
	}

	public override int Read() {
		int b = @in.Read();
		if (b >= 0) {
			signer.Update((byte)b);
		}
		return b;
	}

	public override int ReadInto(byte[] b, int off, int len) {
		int n = @in.ReadInto(b, off, len);
		if (n > 0) {
			signer.BlockUpdate(b, off, n);
		}
		return n;
	}

	public virtual ISigner Signer {
		get {
			return signer;
		}
	}
}
