namespace Org.BouncyCastle.Crypto.Modes;

using Org.BouncyCastle.Sharpen;
using AeadBaseEngine = Org.BouncyCastle.Crypto.Engines.AeadBaseEngine;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsconBaseEngine = Org.BouncyCastle.Crypto.Engines.AsconBaseEngine;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>Ascon-AEAD128 was introduced in NIST Special Publication (SP) 800-232</summary>
/// <remarks>
/// Additional details and the specification can be found in:
/// <see href="https://csrc.nist.gov/pubs/sp/800/232/final">NIST SP 800-232
/// Ascon-Based Lightweight Cryptography Standards for Constrained Devices</see>.
/// For reference source code and implementation details, please see:
/// <see href="https://github.com/ascon/ascon-c">Reference, highly optimized, masked C and
/// ASM implementations of Ascon (NIST SP 800-232)</see>.
/// </remarks>
public partial class AsconAead128 : AsconBaseEngine {
	public AsconAead128() {
		KEY_SIZE = IV_SIZE = MAC_SIZE = AADBufferSize = BlockSize = 16;
		ASCON_IV = 0x00001000808c0001L;
		algorithmName = "Ascon-AEAD128";
		nr = 8;
		dsep = -9223372036854775808L;
		//0x80L << 56
		macSizeLowerBound = 4;
		SetInnerMembers(AeadBaseEngine.ProcessingBufferType.Immediate, AeadBaseEngine.AadOperatorType.DataLimit, AeadBaseEngine.DataOperatorType.DataLimit);
		dataLimitCounter.Init(54);
		decryptionFailureCounter = new AeadBaseEngine.DecryptionFailureCounter();
	}

	protected override long Pad(int i) {
		return 0x01L << (i << 3);
	}

	protected override long LoadBytes(byte[] @in, int inOff) {
		return Pack.LittleEndianToLong(@in, inOff);
	}

	protected override void SetBytes(long n, byte[] bs, int off) {
		Pack.LongToLittleEndian(n, bs, off);
	}

	protected override void Ascon_aeadinit() {
		/* initialize */
		p.Set(ASCON_IV, K0, K1, N0, N1);
		p.P(12);
		p.x3 ^= K0;
		p.x4 ^= K1;
	}

	protected override void ProcessFinalAAD() {
		if (m_aadPos == BlockSize) {
			p.x0 ^= LoadBytes(m_aad, 0);
			p.x1 ^= LoadBytes(m_aad, 8);
			m_aadPos -= BlockSize;
			p.P(nr);
		}
		Arrays.Fill(m_aad, m_aadPos, AADBufferSize, unchecked((byte)(0)));
		if (m_aadPos >= 8) {
			p.x0 ^= Pack.LittleEndianToLong(m_aad, 0);
			p.x1 ^= Pack.LittleEndianToLong(m_aad, 8) ^ Pad(m_aadPos);
		}
		else {
			p.x0 ^= Pack.LittleEndianToLong(m_aad, 0) ^ Pad(m_aadPos);
		}
	}

	protected override void ProcessFinalDecrypt(byte[] input, int inLen, byte[] output, int outOff) {
		if (inLen >= 8) {
			long c0 = Pack.LittleEndianToLong(input, 0);
			inLen -= 8;
			Pack.LongToLittleEndian(p.x0 ^ c0, output, outOff);
			p.x0 = c0;
			if (inLen > 0) {
				long c1 = Pack.LittleEndianToLong_Low(input, 8, inLen);
				Pack.LongToLittleEndian_Low(p.x1 ^ c1, output, outOff + 8, inLen);
				p.x1 &= -(1L << (inLen << 3));
				p.x1 |= c1;
			}
			p.x1 ^= Pad(inLen);
		}
		else {
			if (inLen > 0) {
				long c0 = Pack.LittleEndianToLong_Low(input, 0, inLen);
				Pack.LongToLittleEndian_Low(p.x0 ^ c0, output, outOff, inLen);
				p.x0 &= -(1L << (inLen << 3));
				p.x0 |= c0;
			}
			p.x0 ^= Pad(inLen);
		}
		FinishData(AeadBaseEngine.State.DecFinal);
	}

	protected override void ProcessFinalEncrypt(byte[] input, int inLen, byte[] output, int outOff) {
		if (inLen >= 8) {
			p.x0 ^= Pack.LittleEndianToLong(input, 0);
			inLen -= 8;
			Pack.LongToLittleEndian(p.x0, output, outOff);
			if (inLen > 0) {
				p.x1 ^= Pack.LittleEndianToLong_Low(input, 8, inLen);
				Pack.LongToLittleEndian_Low(p.x1, output, outOff + 8, inLen);
			}
			p.x1 ^= Pad(inLen);
		}
		else {
			if (inLen > 0) {
				p.x0 ^= Pack.LittleEndianToLong_Low(input, 0, inLen);
				Pack.LongToLittleEndian_Low(p.x0, output, outOff, inLen);
			}
			p.x0 ^= Pad(inLen);
		}
		FinishData(AeadBaseEngine.State.EncFinal);
	}

	private void FinishData(AeadBaseEngine.State nextState) {
		p.x2 ^= K0;
		p.x3 ^= K1;
		p.P(12);
		p.x3 ^= K0;
		p.x4 ^= K1;
		m_state = nextState;
	}

	protected override void Init(byte[] key, byte[] iv) {
		int lambda = (MAC_SIZE << 3) - 32;
		long K0 = Pack.LittleEndianToLong(key, 0);
		long K1 = Pack.LittleEndianToLong(key, 8);
		decryptionFailureCounter.Init(lambda);
		if (this.K0 != K0 || this.K1 != K1) {
			dataLimitCounter.Reset();
			decryptionFailureCounter.Reset();
			this.K0 = K0;
			this.K1 = K1;
		}
		N0 = Pack.LittleEndianToLong(iv, 0);
		N1 = Pack.LittleEndianToLong(iv, 8);
	}

	public override string AlgorithmVersion {
		get {
			return "v1.3";
		}
	}
}
