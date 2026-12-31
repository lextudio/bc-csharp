namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPgpDigestCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculator;
using Sha1Digest = Org.BouncyCastle.Crypto.Digests.Sha1Digest;

internal partial class Sha1pgpDigestCalculator : IPgpDigestCalculator {
	private IDigest digest = new Sha1Digest();

	public virtual int Algorithm {
		get {
			return IHashAlgorithmTags.Sha1;
		}
	}

	public virtual OutputStream OutputStream {
		get {
			return new Sha1pgpDigestCalculator.DigestOutputStream(digest);
		}
	}

	public virtual byte[] Digest {
		get {
			byte[] d = new byte[digest.GetDigestSize()];
			digest.DoFinal(d, 0);
			return d;
		}
	}

	public virtual void Reset() {
		digest.Reset();
	}

	internal partial class DigestOutputStream : OutputStream {
		internal IDigest dig;

		internal DigestOutputStream(IDigest dig) {
			this.dig = dig;
		}

		public override void Write(byte[] bytes, int off, int len) {
			dig.BlockUpdate(bytes, off, len);
		}

		public override void Write(byte[] bytes) {
			dig.BlockUpdate(bytes, 0, bytes.Length);
		}

		public override void Write(int b) {
			dig.Update((byte)b);
		}
	}
}
