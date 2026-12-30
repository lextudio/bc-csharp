namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;

/*
 * Wrapper removes exposure to the Memoable interface on an ExtendedDigest implementation.
 */
public partial class NonMemoableDigest : IExtendedDigest {
	private IExtendedDigest mBaseDigest;

	/*
	 * Base constructor.
	 *
	 * @param baseDigest underlying digest to use.
	 * @throws IllegalArgumentException if baseDigest is null
	 */
	public NonMemoableDigest(IExtendedDigest baseDigest) {
		if (baseDigest == null) {
			throw new System.ArgumentException("baseDigest must not be null");
		}
		this.mBaseDigest = baseDigest;
	}

	public virtual string AlgorithmName {
		get {
			return mBaseDigest.AlgorithmName;
		}
	}

	public virtual int GetDigestSize() {
		return mBaseDigest.GetDigestSize();
	}

	public virtual void Update(byte @in) {
		mBaseDigest.Update(@in);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		mBaseDigest.BlockUpdate(@in, inOff, len);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		return mBaseDigest.DoFinal(@out, outOff);
	}

	public virtual void Reset() {
		mBaseDigest.Reset();
	}

	public virtual int GetByteLength() {
		return mBaseDigest.GetByteLength();
	}
}
