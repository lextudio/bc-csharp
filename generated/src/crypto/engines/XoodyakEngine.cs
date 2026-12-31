namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using Integers = Org.BouncyCastle.Utilities.Integers;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using XoodyakDigest = Org.BouncyCastle.Crypto.Digests.XoodyakDigest;

/// <summary>
/// Xoodyak v1, <see href="https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/xoodyak-spec-final.pdf"></see>
/// </summary>
/// <remarks>
/// Xoodyak with reference to C Reference Impl from: <see href="https://github.com/XKCP/XKCP"></see>
/// </remarks>
public partial class XoodyakEngine : AeadBaseEngine {
	private readonly byte[] state;

	private int phase;

	private int mode;

	private const int f_bPrime_1 = 47;

	private byte[] K;

	private byte[] iv;

	private const int PhaseUp = 2;

	private const int PhaseDown = 1;

	private static readonly int[] RC = new int[] { 0x00000058, 0x00000038, 0x000003C0, 0x000000D0, 0x00000120, 0x00000014, 0x00000060, 0x0000002C, 0x00000380, 0x000000F0, 0x000001A0, 0x00000012 };

	private bool encrypted;

	private byte aadcd;

	private const int ModeKeyed = 0;

	private const int ModeHash = 1;

	public XoodyakEngine() {
		algorithmName = "Xoodyak AEAD";
		KEY_SIZE = IV_SIZE = MAC_SIZE = 16;
		BlockSize = 24;
		AADBufferSize = 44;
		state = new byte[48];
		SetInnerMembers(AeadBaseEngine.ProcessingBufferType.Immediate, AeadBaseEngine.AadOperatorType.Default, AeadBaseEngine.DataOperatorType.Counter);
	}

	protected override void Init(byte[] key, byte[] iv) {
		K = key;
		this.iv = iv;
	}

	protected override void ProcessBufferAAD(byte[] input, int inOff) {
		AbsorbAny(input, inOff, AADBufferSize, (sbyte)aadcd);
		aadcd = 0;
	}

	protected override void ProcessFinalAAD() {
		AbsorbAny(m_aad, 0, m_aadPos, (sbyte)aadcd);
	}

	protected override void FinishAAD(AeadBaseEngine.State nextState, bool isDoFinal) {
		FinishAAD3(nextState, isDoFinal);
	}

	protected override void ProcessBufferEncrypt(byte[] input, int inOff, byte[] output, int outOff) {
		Up(mode, state, encrypted ? 0 : 0x80);
		/* Up without extract */
		/* Extract from Up and Add */
		Bytes.Xor(BlockSize, state, input, inOff, output, outOff);
		Down(mode, state, input, inOff, BlockSize, 0x00);
		phase = PhaseDown;
		encrypted = true;
	}

	protected override void ProcessBufferDecrypt(byte[] input, int inOff, byte[] output, int outOff) {
		Up(mode, state, encrypted ? 0 : 0x80);
		/* Up without extract */
		/* Extract from Up and Add */
		Bytes.Xor(BlockSize, state, input, inOff, output, outOff);
		Down(mode, state, output, outOff, BlockSize, 0x00);
		phase = PhaseDown;
		encrypted = true;
	}

	protected override void ProcessFinalBlock(byte[] output, int outOff) {
		if (m_bufPos != 0 || !encrypted) {
			Up(mode, state, encrypted ? 0 : 0x80);
			/* Up without extract */
			/* Extract from Up and Add */
			Bytes.Xor(m_bufPos, state, m_buf, 0, output, outOff);
			if (forEncryption) {
				Down(mode, state, m_buf, 0, m_bufPos, 0x00);
			}
			else {
				Down(mode, state, output, outOff, m_bufPos, 0x00);
			}
			phase = PhaseDown;
		}
		Up(mode, state, 0x40);
		JavaSystem.Arraycopy(state, 0, mac, 0, MAC_SIZE);
		phase = PhaseUp;
	}

	protected override void Reset(bool clearMac) {
		base.Reset(clearMac);
		Arrays.Fill(state, unchecked((byte)(0)));
		encrypted = false;
		phase = PhaseUp;
		aadcd = unchecked((byte)(0x03));
		//Absorb key
		int KLen = K.Length;
		int IDLen = iv.Length;
		byte[] KID = new byte[AADBufferSize];
		mode = ModeKeyed;
		JavaSystem.Arraycopy(K, 0, KID, 0, KLen);
		JavaSystem.Arraycopy(iv, 0, KID, KLen, IDLen);
		KID[KLen + IDLen] = (byte)IDLen;
		AbsorbAny(KID, 0, KLen + IDLen + 1, 0x02);
	}

	private void AbsorbAny(byte[] X, int Xoff, int XLen, int Cd) {
		int splitLen;
		if (phase != PhaseUp) {
			Up(mode, state, 0);
		}
		do {
			splitLen = JavaMath.Min(XLen, AADBufferSize);
			Down(mode, state, X, Xoff, splitLen, Cd);
			phase = PhaseDown;
			Cd = 0;
			Xoff += splitLen;
			XLen -= splitLen;
		} while (XLen != 0);
	}

	public static void Up(XoodyakDigest.Friend friend, int mode, byte[] state, int Cu) {
		if (null == friend) {
			throw new System.ArgumentNullException(null, "This method is only for use by XoodyakDigest");
		}
		Up(mode, state, Cu);
	}

	private static void Up(int mode, byte[] state, int Cu) {
		if (mode != ModeHash) {
			state[f_bPrime_1] = unchecked((byte)(state[f_bPrime_1] ^ (Cu)));
		}
		int a0 = Pack.LittleEndianToInt(state, 0);
		int a1 = Pack.LittleEndianToInt(state, 4);
		int a2 = Pack.LittleEndianToInt(state, 8);
		int a3 = Pack.LittleEndianToInt(state, 12);
		int a4 = Pack.LittleEndianToInt(state, 16);
		int a5 = Pack.LittleEndianToInt(state, 20);
		int a6 = Pack.LittleEndianToInt(state, 24);
		int a7 = Pack.LittleEndianToInt(state, 28);
		int a8 = Pack.LittleEndianToInt(state, 32);
		int a9 = Pack.LittleEndianToInt(state, 36);
		int a10 = Pack.LittleEndianToInt(state, 40);
		int a11 = Pack.LittleEndianToInt(state, 44);
		for (int i = 0; i < 12; ++i) {
			/* Theta: Column Parity Mixer */
			int p0 = a0 ^ a4 ^ a8;
			int p1 = a1 ^ a5 ^ a9;
			int p2 = a2 ^ a6 ^ a10;
			int p3 = a3 ^ a7 ^ a11;
			int e0 = Integers.RotateLeft(p3, 5) ^ Integers.RotateLeft(p3, 14);
			int e1 = Integers.RotateLeft(p0, 5) ^ Integers.RotateLeft(p0, 14);
			int e2 = Integers.RotateLeft(p1, 5) ^ Integers.RotateLeft(p1, 14);
			int e3 = Integers.RotateLeft(p2, 5) ^ Integers.RotateLeft(p2, 14);
			a0 ^= e0;
			a4 ^= e0;
			a8 ^= e0;
			a1 ^= e1;
			a5 ^= e1;
			a9 ^= e1;
			a2 ^= e2;
			a6 ^= e2;
			a10 ^= e2;
			a3 ^= e3;
			a7 ^= e3;
			a11 ^= e3;
			/* Rho-west: plane shift */
			int b0 = a0;
			int b1 = a1;
			int b2 = a2;
			int b3 = a3;
			int b4 = a7;
			int b5 = a4;
			int b6 = a5;
			int b7 = a6;
			int b8 = Integers.RotateLeft(a8, 11);
			int b9 = Integers.RotateLeft(a9, 11);
			int b10 = Integers.RotateLeft(a10, 11);
			int b11 = Integers.RotateLeft(a11, 11);
			/* Iota: round ant */
			b0 ^= RC[i];
			/* Chi: non-linear layer */
			a0 = b0 ^ (~b4 & b8);
			a1 = b1 ^ (~b5 & b9);
			a2 = b2 ^ (~b6 & b10);
			a3 = b3 ^ (~b7 & b11);
			a4 = b4 ^ (~b8 & b0);
			a5 = b5 ^ (~b9 & b1);
			a6 = b6 ^ (~b10 & b2);
			a7 = b7 ^ (~b11 & b3);
			b8 ^= (~b0 & b4);
			b9 ^= (~b1 & b5);
			b10 ^= (~b2 & b6);
			b11 ^= (~b3 & b7);
			/* Rho-east: plane shift */
			a4 = Integers.RotateLeft(a4, 1);
			a5 = Integers.RotateLeft(a5, 1);
			a6 = Integers.RotateLeft(a6, 1);
			a7 = Integers.RotateLeft(a7, 1);
			a8 = Integers.RotateLeft(b10, 8);
			a9 = Integers.RotateLeft(b11, 8);
			a10 = Integers.RotateLeft(b8, 8);
			a11 = Integers.RotateLeft(b9, 8);
		}
		Pack.IntToLittleEndian(a0, state, 0);
		Pack.IntToLittleEndian(a1, state, 4);
		Pack.IntToLittleEndian(a2, state, 8);
		Pack.IntToLittleEndian(a3, state, 12);
		Pack.IntToLittleEndian(a4, state, 16);
		Pack.IntToLittleEndian(a5, state, 20);
		Pack.IntToLittleEndian(a6, state, 24);
		Pack.IntToLittleEndian(a7, state, 28);
		Pack.IntToLittleEndian(a8, state, 32);
		Pack.IntToLittleEndian(a9, state, 36);
		Pack.IntToLittleEndian(a10, state, 40);
		Pack.IntToLittleEndian(a11, state, 44);
	}

	public static void Down(XoodyakDigest.Friend friend, int mode, byte[] state, byte[] Xi, int XiOff, int XiLen, int Cd) {
		if (null == friend) {
			throw new System.ArgumentNullException(null, "This method is only for use by XoodyakDigest");
		}
		Down(mode, state, Xi, XiOff, XiLen, Cd);
	}

	private static void Down(int mode, byte[] state, byte[] Xi, int XiOff, int XiLen, int Cd) {
		Bytes.XorTo(XiLen, Xi, XiOff, state);
		state[XiLen] = unchecked((byte)(state[XiLen] ^ (0x01)));
		state[f_bPrime_1] = unchecked((byte)(state[f_bPrime_1] ^ ((mode == ModeHash) ? (Cd & 0x01) : Cd)));
	}
}
