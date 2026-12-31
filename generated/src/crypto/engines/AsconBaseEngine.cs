namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;

public abstract partial class AsconBaseEngine : AeadBaseEngine {
	protected int nr;

	protected long K0;

	protected long K1;

	protected long N0;

	protected long N1;

	protected long ASCON_IV;

	internal AsconPermutationFriend.AsconPermutation p = new AsconPermutationFriend.AsconPermutation();

	protected long dsep;

	//domain separation
	protected abstract long Pad(int i);

	protected abstract long LoadBytes(byte[] @in, int inOff);

	protected abstract void SetBytes(long n, byte[] bs, int off);

	protected abstract void Ascon_aeadinit();

	protected override void FinishAAD(AeadBaseEngine.State nextState, bool isDofinal) {
		// State indicates whether we ever received AAD
		switch (m_state.ord) {
		case AeadBaseEngine.State.DEC_AAD:
		case AeadBaseEngine.State.ENC_AAD:
			this.ProcessFinalAAD();
			p.P(nr);
			break;
		default:
			break;
		}
		// domain separation
		p.x4 ^= dsep;
		m_aadPos = 0;
		m_state = nextState;
	}

	protected abstract void ProcessFinalDecrypt(byte[] input, int inLen, byte[] output, int outOff);

	protected abstract void ProcessFinalEncrypt(byte[] input, int inLen, byte[] output, int outOff);

	protected override void ProcessBufferAAD(byte[] buffer, int inOff) {
		p.x0 ^= LoadBytes(buffer, inOff);
		if (BlockSize == 16) {
			p.x1 ^= LoadBytes(buffer, 8 + inOff);
		}
		p.P(nr);
	}

	protected override void ProcessFinalBlock(byte[] output, int outOff) {
		if (forEncryption) {
			ProcessFinalEncrypt(m_buf, m_bufPos, output, outOff);
		}
		else {
			ProcessFinalDecrypt(m_buf, m_bufPos, output, outOff);
		}
		SetBytes(p.x3, mac, 0);
		SetBytes(p.x4, mac, 8);
	}

	protected override void ProcessBufferDecrypt(byte[] buffer, int bufOff, byte[] output, int outOff) {
		long t0 = LoadBytes(buffer, bufOff);
		SetBytes(p.x0 ^ t0, output, outOff);
		p.x0 = t0;
		if (BlockSize == 16) {
			long t1 = LoadBytes(buffer, bufOff + 8);
			SetBytes(p.x1 ^ t1, output, outOff + 8);
			p.x1 = t1;
		}
		p.P(nr);
	}

	protected override void ProcessBufferEncrypt(byte[] buffer, int bufOff, byte[] output, int outOff) {
		p.x0 ^= LoadBytes(buffer, bufOff);
		SetBytes(p.x0, output, outOff);
		if (BlockSize == 16) {
			p.x1 ^= LoadBytes(buffer, bufOff + 8);
			SetBytes(p.x1, output, outOff + 8);
		}
		p.P(nr);
	}

	protected override void Reset(bool clearMac) {
		base.Reset(clearMac);
		Ascon_aeadinit();
	}

	public abstract string AlgorithmVersion { get; }
}
