namespace Org.BouncyCastle.Crypto.Io;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

public partial class DigestInputStream : FilterInputStream {
	protected IDigest digest;

	public DigestInputStream(InputStream stream, IDigest digest) : base(stream) {
		this.digest = digest;
	}

	public override int Read() {
		int b = @in.Read();
		if (b >= 0) {
			digest.Update((byte)b);
		}
		return b;
	}

	public override int ReadInto(byte[] b, int off, int len) {
		int n = @in.ReadInto(b, off, len);
		if (n > 0) {
			digest.BlockUpdate(b, off, n);
		}
		return n;
	}

	public virtual IDigest Digest {
		get {
			return digest;
		}
	}
}
