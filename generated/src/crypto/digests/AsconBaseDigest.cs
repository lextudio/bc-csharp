namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using AsconPermutationFriend = Org.BouncyCastle.Crypto.Engines.AsconPermutationFriend;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;

public abstract partial class AsconBaseDigest : BufferBaseDigest {
	public partial class Friend {
		internal static readonly AsconBaseDigest.Friend INSTANCE = new AsconBaseDigest.Friend();

		internal Friend() {
		}
	}

	internal AsconPermutationFriend.AsconPermutation p;

	protected int ASCON_PB_ROUNDS = 12;

	protected AsconBaseDigest() : base(BufferBaseDigest.ProcessingBufferType.Immediate, 8) {
		p = AsconPermutationFriend.GetAsconPermutation(IsapDigest.Friend.GetFriend(AsconBaseDigest.Friend.INSTANCE));
		DigestSize = 32;
	}

	protected abstract long Pad(int i);

	protected abstract long LoadBytes(byte[] bytes, int inOff);

	protected abstract long LoadBytes(byte[] bytes, int inOff, int n);

	protected abstract void SetBytes(long w, byte[] bytes, int inOff);

	protected abstract void SetBytes(long w, byte[] bytes, int inOff, int n);

	protected override void ProcessBytes(byte[] input, int inOff) {
		p.x0 ^= LoadBytes(input, inOff);
		p.P(ASCON_PB_ROUNDS);
	}

	protected override void Finish(byte[] output, int outOff) {
		PadAndAbsorb();
		/* squeeze full output blocks */
		Squeeze(output, outOff, DigestSize);
	}

	protected virtual void PadAndAbsorb() {
		p.x0 ^= LoadBytes(m_buf, 0, m_bufPos) ^ Pad(m_bufPos);
		p.P(12);
	}

	protected virtual void Squeeze(byte[] output, int outOff, int len) {
		/* squeeze full output blocks */
		while (len > BlockSize) {
			SetBytes(p.x0, output, outOff);
			p.P(ASCON_PB_ROUNDS);
			outOff += BlockSize;
			len -= BlockSize;
		}
		/* squeeze final output block */
		SetBytes(p.x0, output, outOff, len);
	}

	protected virtual int Hash(byte[] output, int outOff, int outLen) {
		EnsureSufficientOutputBuffer(output, outOff, outLen);
		PadAndAbsorb();
		/* squeeze full output blocks */
		Squeeze(output, outOff, outLen);
		return outLen;
	}

	protected virtual void EnsureSufficientOutputBuffer(byte[] output, int outOff, int len) {
		if (outOff + len > output.Length) {
			throw new OutputLengthException("output buffer is too short");
		}
	}
}
