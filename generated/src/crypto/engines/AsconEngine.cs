namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using AsconAead128 = Org.BouncyCastle.Crypto.Modes.AsconAead128;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;

/// <summary>
/// The <c>AsconEngine</c> class provides an implementation of ASCON AEAD version 1.2,
/// based on the official specification available at:
/// <see href="https://ascon.iaik.tugraz.at/">https://ascon.iaik.tugraz.at/</see> and the
/// updated specification document from the NIST competition:
/// <see href="https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/ascon-spec-final.pdf">
/// ASCON Specification (Finalist Round)
/// </see>.
/// </summary>
/// <remarks>
/// <para>
/// This version references the C reference implementation provided by NIST, available at:
/// <see href="https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-submissions/ascon.zip">
/// ASCON C Reference Implementation (NIST Round 2)
/// </see>.
/// </para><para>Deprecated. Now superseded. Please refer to <see cref="AsconAead128"/> (the SP 800-232 version) for future implementations.</para>
/// </remarks>
public partial class AsconEngine : AsconBaseEngine {
	public partial class AsconParameters : Org.BouncyCastle.Sharpen.Enum {
		public static readonly AsconParameters ascon80pq = (AsconParameters)new AsconParameters().Init("ascon80pq", 0);

		public static readonly AsconParameters ascon128a = (AsconParameters)new AsconParameters().Init("ascon128a", 1);

		public static readonly AsconParameters ascon128 = (AsconParameters)new AsconParameters().Init("ascon128", 2);

		private static readonly AsconParameters[] values_ = { ascon80pq, ascon128a, ascon128 };

		public static AsconParameters[] Values() {
			return (AsconParameters[])values_.Clone();
		}

		public static AsconParameters ValueOf(string name) {
			return (AsconParameters)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(AsconParameters), name);
		}
	}

	private readonly AsconEngine.AsconParameters asconParameters;

	private long K2;

	public AsconEngine(AsconEngine.AsconParameters asconParameters) {
		this.asconParameters = asconParameters;
		IV_SIZE = MAC_SIZE = 16;
		switch (asconParameters.Ordinal()) {
		case 0 /* ascon80pq */:
			KEY_SIZE = 20;
			BlockSize = 8;
			ASCON_IV = unchecked((long)0xa0400c0600000000UL);
			algorithmName = "Ascon-80pq AEAD";
			break;
		case 1 /* ascon128a */:
			KEY_SIZE = 16;
			BlockSize = 16;
			ASCON_IV = unchecked((long)0x80800c0800000000UL);
			algorithmName = "Ascon-128a AEAD";
			break;
		case 2 /* ascon128 */:
			KEY_SIZE = 16;
			BlockSize = 8;
			ASCON_IV = unchecked((long)0x80400c0600000000UL);
			algorithmName = "Ascon-128 AEAD";
			break;
		default:
			throw new System.ArgumentException("invalid parameter setting for ASCON AEAD");
		}
		nr = (BlockSize == 8) ? 6 : 8;
		AADBufferSize = BlockSize;
		dsep = 1L;
		SetInnerMembers(AeadBaseEngine.ProcessingBufferType.Immediate, AeadBaseEngine.AadOperatorType.Default, AeadBaseEngine.DataOperatorType.Default);
	}

	protected override long Pad(int i) {
		return 0x80L << (56 - (i << 3));
	}

	protected override long LoadBytes(byte[] @in, int inOff) {
		return Pack.BigEndianToLong(@in, inOff);
	}

	protected override void SetBytes(long n, byte[] bs, int off) {
		Pack.LongToBigEndian(n, bs, off);
	}

	protected override void Ascon_aeadinit() {
		/* initialize */
		p.Set(ASCON_IV, K1, K2, N0, N1);
		if (KEY_SIZE == 20) {
			p.x0 ^= K0;
		}
		p.P(12);
		if (KEY_SIZE == 20) {
			p.x2 ^= K0;
		}
		p.x3 ^= K1;
		p.x4 ^= K2;
	}

	protected override void ProcessFinalAAD() {
		m_aad[m_aadPos] = unchecked((byte)(0x80));
		if (m_aadPos >= 8) {
			p.x0 ^= Pack.BigEndianToLong(m_aad, 0);
			p.x1 ^= Pack.BigEndianToLong(m_aad, 8) & (-1L << (56 - ((m_aadPos - 8) << 3)));
		}
		else {
			p.x0 ^= Pack.BigEndianToLong(m_aad, 0) & (-1L << (56 - (m_aadPos << 3)));
		}
	}

	protected override void ProcessFinalDecrypt(byte[] input, int inLen, byte[] output, int outOff) {
		if (inLen >= 8) {
			long c0 = Pack.BigEndianToLong(input, 0);
			p.x0 ^= c0;
			Pack.LongToBigEndian(p.x0, output, outOff);
			p.x0 = c0;
			outOff += 8;
			inLen -= 8;
			p.x1 ^= Pad(inLen);
			if (inLen > 0) {
				long c1 = Pack.BigEndianToLong_High(input, 8, inLen);
				p.x1 ^= c1;
				Pack.LongToBigEndian_High(p.x1, output, outOff, inLen);
				p.x1 &= -1L >>> (inLen << 3);
				p.x1 ^= c1;
			}
		}
		else {
			p.x0 ^= Pad(inLen);
			if (inLen > 0) {
				long c0 = Pack.BigEndianToLong_High(input, 0, inLen);
				p.x0 ^= c0;
				Pack.LongToBigEndian_High(p.x0, output, outOff, inLen);
				p.x0 &= -1L >>> (inLen << 3);
				p.x0 ^= c0;
			}
		}
		FinishData(AeadBaseEngine.State.DecFinal);
	}

	protected override void ProcessFinalEncrypt(byte[] input, int inLen, byte[] output, int outOff) {
		if (inLen >= 8) {
			p.x0 ^= Pack.BigEndianToLong(input, 0);
			Pack.LongToBigEndian(p.x0, output, outOff);
			outOff += 8;
			inLen -= 8;
			p.x1 ^= Pad(inLen);
			if (inLen > 0) {
				p.x1 ^= Pack.BigEndianToLong_High(input, 8, inLen);
				Pack.LongToBigEndian_High(p.x1, output, outOff, inLen);
			}
		}
		else {
			p.x0 ^= Pad(inLen);
			if (inLen > 0) {
				p.x0 ^= Pack.BigEndianToLong_High(input, 0, inLen);
				Pack.LongToBigEndian_High(p.x0, output, outOff, inLen);
			}
		}
		FinishData(AeadBaseEngine.State.EncFinal);
	}

	protected virtual void FinishData(AeadBaseEngine.State nextState) {
		switch (asconParameters.Ordinal()) {
		case 2 /* ascon128 */:
			p.x1 ^= K1;
			p.x2 ^= K2;
			break;
		case 1 /* ascon128a */:
			p.x2 ^= K1;
			p.x3 ^= K2;
			break;
		case 0 /* ascon80pq */:
			p.x1 ^= (K0 << 32 | K1 >>> 32);
			p.x2 ^= (K1 << 32 | K2 >>> 32);
			p.x3 ^= K2 << 32;
			break;
		default:
			throw new System.InvalidOperationException();
		}
		p.P(12);
		p.x3 ^= K1;
		p.x4 ^= K2;
		m_state = nextState;
	}

	protected override void Init(byte[] key, byte[] iv) {
		N0 = Pack.BigEndianToLong(iv, 0);
		N1 = Pack.BigEndianToLong(iv, 8);
		if (KEY_SIZE == 16) {
			K1 = Pack.BigEndianToLong(key, 0);
			K2 = Pack.BigEndianToLong(key, 8);
		}
		else if (KEY_SIZE == 20) {
			K0 = Pack.BigEndianToInt(key, 0) & 0xffffffffL;
			K1 = Pack.BigEndianToLong(key, 4);
			K2 = Pack.BigEndianToLong(key, 12);
		}
		else {
			throw new System.InvalidOperationException();
		}
	}

	public override string AlgorithmVersion {
		get {
			return "v1.2";
		}
	}
}
