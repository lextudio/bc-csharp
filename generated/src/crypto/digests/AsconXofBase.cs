namespace Org.BouncyCastle.Crypto.Digests;

using Org.BouncyCastle.Sharpen;
using IXof = Org.BouncyCastle.Crypto.IXof;

public abstract partial class AsconXofBase : AsconBaseDigest, IXof {
	private bool m_squeezing;

	private byte[] buffer;

	private int bytesInBuffer;

	public override void Update(byte @in) {
		EnsureNoAbsorbWhileSqueezing(m_squeezing);
		base.Update(@in);
	}

	public override void BlockUpdate(byte[] input, int inOff, int len) {
		EnsureNoAbsorbWhileSqueezing(m_squeezing);
		base.BlockUpdate(input, inOff, len);
	}

	public virtual int Output(byte[] output, int outOff, int outLen) {
		EnsureSufficientOutputBuffer(output, outOff, outLen);
		/* Use buffered output first */
		int bytesOutput = 0;
		if (bytesInBuffer != 0) {
			int startPos = BlockSize - bytesInBuffer;
			int bytesToOutput = JavaMath.Min(outLen, bytesInBuffer);
			JavaSystem.Arraycopy(buffer, startPos, output, outOff, bytesToOutput);
			bytesInBuffer -= bytesToOutput;
			bytesOutput += bytesToOutput;
		}
		int available = outLen - bytesOutput;
		/* If we still need to output data */
		if (available >= BlockSize) {
			/* Output full blocks */
			int bytesToOutput = available - available % BlockSize;
			bytesOutput += Hash(output, outOff + bytesOutput, bytesToOutput);
		}
		/* If we need to output a partial buffer */
		if (bytesOutput < outLen) {
			/* Access the next buffer's worth of data */
			Hash(buffer, 0, BlockSize);
			/* Copy required length of data */
			int bytesToOutput = outLen - bytesOutput;
			JavaSystem.Arraycopy(buffer, 0, output, outOff + bytesOutput, bytesToOutput);
			bytesInBuffer = buffer.Length - bytesToOutput;
			bytesOutput += bytesToOutput;
		}
		/* return the length of data output */
		return bytesOutput;
	}

	public virtual int OutputFinal(byte[] output, int outOff, int outLen) {
		int rlt = Output(output, outOff, outLen);
		Reset();
		return rlt;
	}

	public override void Reset() {
		m_squeezing = false;
		bytesInBuffer = 0;
		base.Reset();
	}

	protected override void PadAndAbsorb() {
		if (!m_squeezing) {
			m_squeezing = true;
			base.PadAndAbsorb();
		}
		else {
			p.P(ASCON_PB_ROUNDS);
		}
	}

	private void EnsureNoAbsorbWhileSqueezing(bool m_squeezing) {
		if (m_squeezing) {
			throw new System.InvalidOperationException("attempt to absorb while squeezing");
		}
	}

	protected AsconXofBase() {
		Init_();
	}

	private void Init_() {
		buffer = new byte[BlockSize];
	}
}
