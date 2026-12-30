namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using IDigest = Org.BouncyCastle.Crypto.IDigest;
using LimitedBuffer = Org.BouncyCastle.Utilities.IO.LimitedBuffer;

public partial class Prehash : IDigest {
	public static Prehash ForDigest(IDigest digest) {
		return new Prehash(digest);
	}

	private readonly string algorithmName;

	private readonly LimitedBuffer buf;

	private Prehash(IDigest digest) {
		algorithmName = digest.AlgorithmName;
		buf = new LimitedBuffer(digest.GetDigestSize());
	}

	public virtual string AlgorithmName {
		get {
			return algorithmName;
		}
	}

	public virtual int GetDigestSize() {
		return buf.Limit;
	}

	public virtual void Update(byte @in) {
		buf.Write((sbyte)@in);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		buf.Write(@in, inOff, len);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		try {
			if (GetDigestSize() != buf.Count) {
				throw new System.InvalidOperationException("Incorrect prehash size");
			}
			return buf.CopyTo(@out, outOff);
		}
		finally {
			Reset();
		}
	}

	public virtual void Reset() {
		buf.Reset();
	}
}
