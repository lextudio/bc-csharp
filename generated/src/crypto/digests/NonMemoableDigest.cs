namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;

/// <summary>Wrapper removes exposure to the Memoable interface on an ExtendedDigest implementation.</summary>
public partial class NonMemoableDigest : IExtendedDigest {
	private IExtendedDigest mBaseDigest;

	/// <summary>Base constructor.</summary>
	/// <param name="baseDigest">underlying digest to use.</param>
	/// <remarks>Throws <c>IllegalArgumentException</c> if baseDigest is null</remarks>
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

	public virtual int ByteLength {
		get {
			return mBaseDigest.ByteLength;
		}
	}
}
