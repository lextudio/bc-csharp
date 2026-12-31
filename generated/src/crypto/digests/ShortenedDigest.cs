namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using IExtendedDigest = Org.BouncyCastle.Crypto.IExtendedDigest;

/// <summary>
/// Wrapper class that reduces the output length of a particular digest to
/// only the first n bytes of the digest function.
/// </summary>
public partial class ShortenedDigest : IExtendedDigest {
	private IExtendedDigest baseDigest;

	private int length;

	/// <summary>Base constructor.</summary>
	/// <param name="baseDigest">underlying digest to use.</param>
	/// <param name="length">length in bytes of the output of doFinal.</param>
	/// <remarks>
	/// Throws <c>IllegalArgumentException</c> if baseDigest is null, or length is greater than baseDigest.getDigestSize().
	/// </remarks>
	public ShortenedDigest(IExtendedDigest baseDigest, int length) {
		if (baseDigest == null) {
			throw new System.ArgumentException("baseDigest must not be null");
		}
		if (length < 1 || length > baseDigest.GetDigestSize()) {
			throw new System.ArgumentException("baseDigest output not large enough to support length");
		}
		this.baseDigest = baseDigest;
		this.length = length;
	}

	public virtual string AlgorithmName {
		get {
			return baseDigest.AlgorithmName + "(" + length * 8 + ")";
		}
	}

	public virtual int GetDigestSize() {
		return length;
	}

	public virtual void Update(byte @in) {
		baseDigest.Update(@in);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		baseDigest.BlockUpdate(@in, inOff, len);
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		if (outOff > @out.Length - length) {
			throw new OutputLengthException("output buffer too short");
		}
		byte[] tmp = new byte[baseDigest.GetDigestSize()];
		baseDigest.DoFinal(tmp, 0);
		JavaSystem.Arraycopy(tmp, 0, @out, outOff, length);
		return length;
	}

	public virtual void Reset() {
		baseDigest.Reset();
	}

	public virtual int ByteLength {
		get {
			return baseDigest.ByteLength;
		}
	}
}
