namespace Org.BouncyCastle.Crypto.Io;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;

public partial class DigestOutputStream : OutputStream {
	protected IDigest digest;

	public DigestOutputStream(IDigest Digest) {
		this.digest = Digest;
	}

	public override void Write(int b) {
		digest.Update((byte)b);
	}

	public override void Write(byte[] b, int off, int len) {
		digest.BlockUpdate(b, off, len);
	}

	public virtual byte[] Digest {
		get {
			byte[] res = new byte[digest.GetDigestSize()];
			digest.DoFinal(res, 0);
			return res;
		}
	}
}
