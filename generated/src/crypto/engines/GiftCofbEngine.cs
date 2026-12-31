namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using Bytes = Org.BouncyCastle.Utilities.Bytes;

/// <summary>
/// GIFT-COFB v1.1, based on the current round 3 submission, https://www.isical.ac.in/~lightweight/COFB/
/// Reference C implementation: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-submissions/elephant.zip
/// Specification: https://csrc.nist.gov/CSRC/media/Projects/lightweight-cryptography/documents/finalist-round/updated-spec-doc/gift-cofb-spec-final.pdf
/// </summary>
public partial class GiftCofbEngine : AeadBaseEngine {
	private byte[] npub;

	private byte[] k;

	private byte[] Y;

	private byte[] input;

	private byte[] offset;

	/*Round constants*/
	private static readonly byte[] GIFT_RC = new byte[] { unchecked((byte)(0x01)), unchecked((byte)(0x03)), unchecked((byte)(0x07)), unchecked((byte)(0x0F)), unchecked((byte)(0x1F)), unchecked((byte)(0x3E)), unchecked((byte)(0x3D)), unchecked((byte)(0x3B)), unchecked((byte)(0x37)), unchecked((byte)(0x2F)), unchecked((byte)(0x1E)), unchecked((byte)(0x3C)), unchecked((byte)(0x39)), unchecked((byte)(0x33)), unchecked((byte)(0x27)), unchecked((byte)(0x0E)), unchecked((byte)(0x1D)), unchecked((byte)(0x3A)), unchecked((byte)(0x35)), unchecked((byte)(0x2B)), unchecked((byte)(0x16)), unchecked((byte)(0x2C)), unchecked((byte)(0x18)), unchecked((byte)(0x30)), unchecked((byte)(0x21)), unchecked((byte)(0x02)), unchecked((byte)(0x05)), unchecked((byte)(0x0B)), unchecked((byte)(0x17)), unchecked((byte)(0x2E)), unchecked((byte)(0x1C)), unchecked((byte)(0x38)), unchecked((byte)(0x31)), unchecked((byte)(0x23)), unchecked((byte)(0x06)), unchecked((byte)(0x0D)), unchecked((byte)(0x1B)), unchecked((byte)(0x36)), unchecked((byte)(0x2D)), unchecked((byte)(0x1A)) };

	public GiftCofbEngine() {
		AADBufferSize = BlockSize = MAC_SIZE = IV_SIZE = KEY_SIZE = 16;
		algorithmName = "GIFT-COFB AEAD";
		SetInnerMembers(AeadBaseEngine.ProcessingBufferType.Buffered, AeadBaseEngine.AadOperatorType.Default, AeadBaseEngine.DataOperatorType.Counter);
	}

	private static int BitPermuteStep(int x, int mask, int shift) {
		int t = ((x >>> shift) ^ x) & mask;
		return x ^ t ^ (t << shift);
	}

	// 4-way perfect unshuffle: maps input bit (4b + r) -> bit (8r + b), i.e. it gathers the four
	// "planes" of S (positions sharing the same r = pos mod 4) into four contiguous bytes (plane r
	// in byte r). Two perfect-unshuffle stages over public masks/shifts only.
	private static int Unshuffle4(int x) {
		x = BitPermuteStep(x, 0x22222222, 1);
		x = BitPermuteStep(x, 0x0C0C0C0C, 2);
		x = BitPermuteStep(x, 0x00F000F0, 4);
		x = BitPermuteStep(x, 0x0000FF00, 8);
		x = BitPermuteStep(x, 0x22222222, 1);
		x = BitPermuteStep(x, 0x0C0C0C0C, 2);
		x = BitPermuteStep(x, 0x00F000F0, 4);
		x = BitPermuteStep(x, 0x0000FF00, 8);
		return x;
	}

	// GIFT PermBits row permutation. The reference recomputed this fixed bit-permutation bit-by-bit
	// (32 shift/mask/or per call). It is an 8x4 -> 4x8 bit-transpose: transpose with unshuffle4, then
	// place plane r into output byte B[r] (B = {b0,b1,b2,b3}, a permutation of 0..3). Implemented with
	// branchless SWAR over PUBLIC masks/shifts only - no secret-indexed memory access, preserving the
	// original's constant-time (L1/L2/L3) behaviour. Byte-identical to the reference: a bit-permutation
	// is GF(2)-linear, verified equal on all 32 single-bit basis vectors for every call pattern.
	private static int Rowperm(int S, int b0, int b1, int b2, int b3) {
		int u = Unshuffle4(S);
		return ((u & 0xFF) << (b0 << 3)) | (((u >>> 8) & 0xFF) << (b1 << 3)) | (((u >>> 16) & 0xFF) << (b2 << 3)) | (((u >>> 24) & 0xFF) << (b3 << 3));
	}

	private void Giftb128(byte[] P, byte[] K, byte[] C) {
		int round;
		int T;
		int[] S = new int[4];
		short[] W = new short[8];
		short T6;
		short T7;
		S[0] = ((P[0] & 0xFF) << 24) | ((P[1] & 0xFF) << 16) | ((P[2] & 0xFF) << 8) | (P[3] & 0xFF);
		S[1] = ((P[4] & 0xFF) << 24) | ((P[5] & 0xFF) << 16) | ((P[6] & 0xFF) << 8) | (P[7] & 0xFF);
		S[2] = ((P[8] & 0xFF) << 24) | ((P[9] & 0xFF) << 16) | ((P[10] & 0xFF) << 8) | (P[11] & 0xFF);
		S[3] = ((P[12] & 0xFF) << 24) | ((P[13] & 0xFF) << 16) | ((P[14] & 0xFF) << 8) | (P[15] & 0xFF);
		W[0] = (short)(((K[0] & 0xFF) << 8) | (K[1] & 0xFF));
		W[1] = (short)(((K[2] & 0xFF) << 8) | (K[3] & 0xFF));
		W[2] = (short)(((K[4] & 0xFF) << 8) | (K[5] & 0xFF));
		W[3] = (short)(((K[6] & 0xFF) << 8) | (K[7] & 0xFF));
		W[4] = (short)(((K[8] & 0xFF) << 8) | (K[9] & 0xFF));
		W[5] = (short)(((K[10] & 0xFF) << 8) | (K[11] & 0xFF));
		W[6] = (short)(((K[12] & 0xFF) << 8) | (K[13] & 0xFF));
		W[7] = (short)(((K[14] & 0xFF) << 8) | (K[15] & 0xFF));
		for (round = 0; round < 40; round++) {
			/*===SubCells===*/
			S[1] ^= S[0] & S[2];
			S[0] ^= S[1] & S[3];
			S[2] ^= S[0] | S[1];
			S[3] ^= S[2];
			S[1] ^= S[3];
			S[3] ^= unchecked((int)0xffffffff);
			S[2] ^= S[0] & S[1];
			T = S[0];
			S[0] = S[3];
			S[3] = T;
			/*===PermBits===*/
			S[0] = Rowperm(S[0], 0, 3, 2, 1);
			S[1] = Rowperm(S[1], 1, 0, 3, 2);
			S[2] = Rowperm(S[2], 2, 1, 0, 3);
			S[3] = Rowperm(S[3], 3, 2, 1, 0);
			/*===AddRoundKey===*/
			S[2] ^= ((W[2] & 0xFFFF) << 16) | (W[3] & 0xFFFF);
			S[1] ^= ((W[6] & 0xFFFF) << 16) | (W[7] & 0xFFFF);
			/*Add round constant*/
			S[3] ^= unchecked((int)0x80000000) ^ (GIFT_RC[round] & 0xFF);
			/*===Key state update===*/
			T6 = (short)(((W[6] & 0xFFFF) >>> 2) | ((W[6] & 0xFFFF) << 14));
			T7 = (short)(((W[7] & 0xFFFF) >>> 12) | ((W[7] & 0xFFFF) << 4));
			W[7] = W[5];
			W[6] = W[4];
			W[5] = W[3];
			W[4] = W[2];
			W[3] = W[1];
			W[2] = W[0];
			W[1] = T7;
			W[0] = T6;
		}
		C[0] = (byte)(S[0] >>> 24);
		C[1] = (byte)(S[0] >>> 16);
		C[2] = (byte)(S[0] >>> 8);
		C[3] = (byte)S[0];
		C[4] = (byte)(S[1] >>> 24);
		C[5] = (byte)(S[1] >>> 16);
		C[6] = (byte)(S[1] >>> 8);
		C[7] = (byte)S[1];
		C[8] = (byte)(S[2] >>> 24);
		C[9] = (byte)(S[2] >>> 16);
		C[10] = (byte)(S[2] >>> 8);
		C[11] = (byte)S[2];
		C[12] = (byte)(S[3] >>> 24);
		C[13] = (byte)(S[3] >>> 16);
		C[14] = (byte)(S[3] >>> 8);
		C[15] = (byte)S[3];
	}

	private void Double_half_block(byte[] s) {
		int mask = ((s[0] & 0xFF) >>> 7) * 27;
		/*x^{64} + x^4 + x^3 + x + 1*/
		for (int i = 0; i < 7; i++) {
			s[i] = (byte)(((s[i] & 0xFF) << 1) | ((s[i + 1] & 0xFF) >>> 7));
		}
		s[7] = (byte)(((s[7] & 0xFF) << 1) ^ mask);
	}

	private void Triple_half_block(byte[] s) {
		byte[] tmp = new byte[8];
		/*x^{64} + x^4 + x^3 + x + 1*/
		for (int i = 0; i < 7; i++) {
			tmp[i] = (byte)(((s[i] & 0xFF) << 1) | ((s[i + 1] & 0xFF) >>> 7));
		}
		tmp[7] = (byte)(((s[7] & 0xFF) << 1) ^ (((s[0] & 0xFF) >>> 7) * 27));
		Bytes.XorTo(8, tmp, s);
	}

	private void Pho1(byte[] d, byte[] Y, byte[] M, int mOff, int no_of_bytes) {
		byte[] tmpM = new byte[16];
		byte[] tmp = new byte[16];
		if (no_of_bytes == 0) {
			tmpM[0] = unchecked((byte)(0x80));
		}
		else if (no_of_bytes < 16) {
			JavaSystem.Arraycopy(M, mOff, tmpM, 0, no_of_bytes);
			tmpM[no_of_bytes] = unchecked((byte)(0x80));
		}
		else {
			JavaSystem.Arraycopy(M, mOff, tmpM, 0, no_of_bytes);
		}
		//G(Y, Y);
		/*Y[1],Y[2] -> Y[2],Y[1]<<<1*/
		JavaSystem.Arraycopy(Y, 8, tmp, 0, 8);
		for (int i = 0; i < 7; i++) {
			tmp[i + 8] = (byte)((Y[i] & 0xFF) << 1 | (Y[i + 1] & 0xFF) >>> 7);
		}
		tmp[15] = (byte)((Y[7] & 0xFF) << 1 | (Y[0] & 0xFF) >>> 7);
		JavaSystem.Arraycopy(tmp, 0, Y, 0, 16);
		Bytes.Xor(16, Y, tmpM, d);
	}

	protected override void ProcessBufferAAD(byte[] @in, int inOff) {
		Pho1(input, Y, @in, inOff, 16);
		/* offset = 2*offset */
		Double_half_block(offset);
		Bytes.XorTo(8, offset, input);
		/* Y[i] = E(X[i]) */
		Giftb128(input, k, Y);
	}

	protected override void ProcessFinalAAD() {
		int len = dataOperator.Len - (forEncryption ? 0 : MAC_SIZE);
		/* last byte[] */
		/* full byte[]: offset = 3*offset */
		/* partial byte[]: offset = 3^2*offset */
		Triple_half_block(offset);
		if (((m_aadPos & 15) != 0) || m_state == AeadBaseEngine.State.DecInit || m_state == AeadBaseEngine.State.EncInit) {
			Triple_half_block(offset);
		}
		if (len == 0) {
			/* empty M: offset = 3^2*offset */
			Triple_half_block(offset);
			Triple_half_block(offset);
		}
		/* X[i] = (pad(A[i]) + G(Y[i-1])) + offset */
		Pho1(input, Y, m_aad, 0, m_aadPos);
		Bytes.XorTo(8, offset, input);
		/* Y[a] = E(X[a]) */
		Giftb128(input, k, Y);
	}

	protected override void FinishAAD(AeadBaseEngine.State nextState, bool isDoFinal) {
		FinishAAD3(nextState, isDoFinal);
	}

	protected override void Init(byte[] key, byte[] iv) {
		npub = iv;
		k = key;
		Y = new byte[BlockSize];
		input = new byte[16];
		offset = new byte[8];
	}

	protected override void ProcessFinalBlock(byte[] output, int outOff) {
		int len = dataOperator.Len - (forEncryption ? 0 : MAC_SIZE);
		if (len != 0) {
			/* full block: offset = 3*offset */
			/* empty data / partial block: offset = 3^2*offset */
			Triple_half_block(offset);
			if ((len & 15) != 0) {
				Triple_half_block(offset);
			}
			/* last block */
			/* C[m] = Y[m+a-1] + M[m]*/
			/* X[a+m] = M[m] + G(Y[m+a-1]) + offset */
			Bytes.Xor(m_bufPos, Y, m_buf, 0, output, outOff);
			if (forEncryption) {
				Pho1(input, Y, m_buf, 0, m_bufPos);
			}
			else {
				Pho1(input, Y, output, outOff, m_bufPos);
			}
			Bytes.XorTo(8, offset, input);
			/* T = E(X[m+a]) */
			Giftb128(input, k, Y);
		}
		JavaSystem.Arraycopy(Y, 0, mac, 0, BlockSize);
	}

	protected override void ProcessBufferEncrypt(byte[] inputM, int inOff, byte[] output, int outOff) {
		/* Process M */
		/* full byte[]s */
		Double_half_block(offset);
		/* C[i] = Y[i+a-1] + M[i]*/
		/* X[i] = M[i] + G(Y[i+a-1]) + offset */
		Bytes.Xor(BlockSize, Y, inputM, inOff, output, outOff);
		Pho1(input, Y, inputM, inOff, BlockSize);
		Bytes.XorTo(8, offset, input);
		/* Y[i] = E(X[i+a]) */
		Giftb128(input, k, Y);
	}

	protected override void ProcessBufferDecrypt(byte[] inputM, int inOff, byte[] output, int outOff) {
		/* Process M */
		/* full byte[]s */
		Double_half_block(offset);
		/* C[i] = Y[i+a-1] + M[i]*/
		/* X[i] = M[i] + G(Y[i+a-1]) + offset */
		Bytes.Xor(BlockSize, Y, inputM, inOff, output, outOff);
		Pho1(input, Y, output, outOff, BlockSize);
		Bytes.XorTo(8, offset, input);
		/* Y[i] = E(X[i+a]) */
		Giftb128(input, k, Y);
	}

	protected override void Reset(bool clearMac) {
		base.Reset(clearMac);
		/*nonce is 128-bit*/
		JavaSystem.Arraycopy(npub, 0, input, 0, IV_SIZE);
		Giftb128(input, k, Y);
		JavaSystem.Arraycopy(Y, 0, offset, 0, 8);
	}
}
