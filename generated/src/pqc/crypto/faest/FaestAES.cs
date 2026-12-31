namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;

/// <summary>Compute-S-box AES / Rijndael for FAEST v2.0.</summary>
/// <remarks>
/// <para>
/// Handles three block sizes:
/// </para><list type="bullet">
///   <item><description>4 words (16 bytes): standard AES — key sizes 128, 192, 256 bits.</description></item>
///   <item><description>6 words (24 bytes): Rijndael-192 — FAEST-EM-192 OWF.</description></item>
///   <item><description>8 words (32 bytes): Rijndael-256 — FAEST-EM-256 OWF.</description></item>
/// </list>
/// The number of rounds follows the spec: 10 for 128-bit, 12 for 192-bit,
/// 14 for 256-bit (where the parameter is the larger of key bits and block bits).
/// <para>
/// Implementation is bit-serial constant-time: the S-box uses <c>BF8.inv</c>
/// plus an affine combination of <c>BF8.parity</c> terms rather than a
/// lookup table. The MixColumns multiplies use <c>BF8.mul</c> for the
/// <c>×02</c> / <c>×03</c> fixed constants. No data-dependent
/// memory access on any secret-influenced value.
/// </para><para>
/// State layout (matching the C reference): byte array of length
/// <c>blockWords * 4</c>, indexed as <c>state[c * 4 + r]</c> (column-major,
/// each AES column is four consecutive bytes).
/// </para><para>
/// faest-ref source of truth: <c>aes.c</c>.</para>
/// </remarks>
internal sealed partial class FaestAes {
	/// <summary>AES round constants. faest-ref: aes.c:32.</summary>
	private static readonly int[] ROUND_CONSTANTS = new int[] { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a, 0x2f, 0x5e, 0xbc, 0x63, 0xc6, 0x97, 0x35, 0x6a, 0xd4, 0xb3, 0x7d, 0xfa, 0xef, 0xc5, 0x91 };

	/// <summary>Bytes per AES word (one column).</summary>
	internal const int AES_NR = 4;

	internal const int AES_BLOCK_WORDS = 4;

	internal const int RIJNDAEL_BLOCK_WORDS_192 = 6;

	internal const int RIJNDAEL_BLOCK_WORDS_256 = 8;

	internal const int KEY_WORDS_128 = 4;

	internal const int KEY_WORDS_192 = 6;

	internal const int KEY_WORDS_256 = 8;

	internal const int ROUNDS_128 = 10;

	internal const int ROUNDS_192 = 12;

	internal const int ROUNDS_256 = 14;

	internal const int MAX_ROUNDS = 14;

	private FaestAes() {
	}

	/// <summary>
	/// Compute one AES S-box value: <c>SubBytes(x) = A * inv(x) + b</c>.
	/// faest-ref: <c>compute_sbox</c>, aes.c:37.
	/// </summary>
	internal static int Sbox(int @in) {
		int t = Bf8.Inv(@in);
		int t0 = 0;
		t0 ^= Bf8.Parity(t & 0xF1) << 0;
		// bits 0,4,5,6,7
		t0 ^= Bf8.Parity(t & 0xE3) << 1;
		// bits 0,1,5,6,7
		t0 ^= Bf8.Parity(t & 0xC7) << 2;
		// bits 0,1,2,6,7
		t0 ^= Bf8.Parity(t & 0x8F) << 3;
		// bits 0,1,2,3,7
		t0 ^= Bf8.Parity(t & 0x1F) << 4;
		// bits 0,1,2,3,4
		t0 ^= Bf8.Parity(t & 0x3E) << 5;
		// bits 1,2,3,4,5
		t0 ^= Bf8.Parity(t & 0x7C) << 6;
		// bits 2,3,4,5,6
		t0 ^= Bf8.Parity(t & 0xF8) << 7;
		// bits 3,4,5,6,7
		return (t0 ^ 0x63) & 0xff;
	}

	/// <summary>
	/// Expand <c>key[keyOff..keyOff + keyWords*4]</c> into <c>(numRounds+1)*blockWords*4</c>
	/// round-key bytes. <c>roundKeys[r*blockWords*4 + c*4 + i]</c> is byte <c>i</c>
	/// of column <c>c</c> in round <c>r</c>'s key.
	/// faest-ref: <c>expand_key</c>, aes.c:139.
	/// </summary>
	internal static void ExpandKey(byte[] roundKeys, byte[] key, int keyOff, int keyWords, int blockWords, int numRounds) {
		// Step 1: copy the key into the first keyWords columns of the schedule.
		for (int k = 0; k < keyWords; k++) {
			int rkIdx = (k / blockWords) * blockWords * 4 + (k % blockWords) * 4;
			roundKeys[rkIdx] = key[keyOff + 4 * k];
			roundKeys[rkIdx + 1] = key[keyOff + 4 * k + 1];
			roundKeys[rkIdx + 2] = key[keyOff + 4 * k + 2];
			roundKeys[rkIdx + 3] = key[keyOff + 4 * k + 3];
		}
		// Step 2: extend.
		int totalWords = blockWords * (numRounds + 1);
		int[] tmp = new int[4];
		for (int k = keyWords; k < totalWords; k++) {
			int prevIdx = ((k - 1) / blockWords) * blockWords * 4 + ((k - 1) % blockWords) * 4;
			tmp[0] = roundKeys[prevIdx] & 0xff;
			tmp[1] = roundKeys[prevIdx + 1] & 0xff;
			tmp[2] = roundKeys[prevIdx + 2] & 0xff;
			tmp[3] = roundKeys[prevIdx + 3] & 0xff;
			if (k % keyWords == 0) {
				// rot_word
				int t = tmp[0];
				tmp[0] = tmp[1];
				tmp[1] = tmp[2];
				tmp[2] = tmp[3];
				tmp[3] = t;
				// sub_words
				tmp[0] = Sbox(tmp[0]);
				tmp[1] = Sbox(tmp[1]);
				tmp[2] = Sbox(tmp[2]);
				tmp[3] = Sbox(tmp[3]);
				tmp[0] ^= ROUND_CONSTANTS[(k / keyWords) - 1];
			}
			if (keyWords > 6 && (k % keyWords) == 4) {
				tmp[0] = Sbox(tmp[0]);
				tmp[1] = Sbox(tmp[1]);
				tmp[2] = Sbox(tmp[2]);
				tmp[3] = Sbox(tmp[3]);
			}
			int m = k - keyWords;
			int mIdx = (m / blockWords) * blockWords * 4 + (m % blockWords) * 4;
			int kIdx = (k / blockWords) * blockWords * 4 + (k % blockWords) * 4;
			roundKeys[kIdx] = (byte)((roundKeys[mIdx] & 0xff) ^ tmp[0]);
			roundKeys[kIdx + 1] = (byte)((roundKeys[mIdx + 1] & 0xff) ^ tmp[1]);
			roundKeys[kIdx + 2] = (byte)((roundKeys[mIdx + 2] & 0xff) ^ tmp[2]);
			roundKeys[kIdx + 3] = (byte)((roundKeys[mIdx + 3] & 0xff) ^ tmp[3]);
		}
	}

	/// <summary>
	/// AES round: SubBytes + ShiftRows + MixColumns + AddRoundKey for rounds 1..numRounds-1,
	///  then SubBytes + ShiftRows + AddRoundKey for the final round.
	///  faest-ref: <c>aes_encrypt</c>, aes.c:242.
	/// </summary>
	internal static void Encrypt(byte[] state, byte[] roundKeys, int blockWords, int numRounds) {
		AddRoundKey(state, roundKeys, 0, blockWords);
		for (int round = 1; round < numRounds; ++round) {
			SubBytes(state, blockWords);
			ShiftRow(state, blockWords);
			MixColumn(state, blockWords);
			AddRoundKey(state, roundKeys, round, blockWords);
		}
		SubBytes(state, blockWords);
		ShiftRow(state, blockWords);
		AddRoundKey(state, roundKeys, numRounds, blockWords);
	}

	internal static void AddRoundKey(byte[] state, byte[] roundKeys, int round, int blockWords) {
		int @base = round * blockWords * 4;
		for (int i = 0; i < blockWords * 4; i++) {
			state[i] = (byte)((state[i] & 0xff) ^ (roundKeys[@base + i] & 0xff));
		}
	}

	internal static void SubBytes(byte[] state, int blockWords) {
		for (int i = 0; i < blockWords * 4; i++) {
			state[i] = (byte)Sbox(state[i] & 0xff);
		}
	}

	/// <summary>
	/// ShiftRows with the block-size-dependent offsets per Rijndael spec.
	/// faest-ref: <c>shift_row</c>, aes.c:79.
	/// </summary>
	internal static void ShiftRow(byte[] state, int blockWords) {
		byte[] next = new byte[blockWords * 4];
		if (blockWords == 4 || blockWords == 6) {
			for (int i = 0; i < blockWords; ++i) {
				next[i * 4] = state[i * 4];
				next[i * 4 + 1] = state[((i + 1) % blockWords) * 4 + 1];
				next[i * 4 + 2] = state[((i + 2) % blockWords) * 4 + 2];
				next[i * 4 + 3] = state[((i + 3) % blockWords) * 4 + 3];
			}
		}
		else {
			for (int i = 0; i < blockWords; ++i) {
				next[i * 4] = state[i * 4];
				next[i * 4 + 1] = state[((i + 1) % 8) * 4 + 1];
				next[i * 4 + 2] = state[((i + 3) % 8) * 4 + 2];
				next[i * 4 + 3] = state[((i + 4) % 8) * 4 + 3];
			}
		}
		JavaSystem.Arraycopy(next, 0, state, 0, blockWords * 4);
	}

	/// <summary>MixColumns. faest-ref: <c>mix_column</c>, aes.c:106.</summary>
	internal static void MixColumn(byte[] state, int blockWords) {
		for (int c = 0; c < blockWords; c++) {
			int s0 = state[c * 4] & 0xff;
			int s1 = state[c * 4 + 1] & 0xff;
			int s2 = state[c * 4 + 2] & 0xff;
			int s3 = state[c * 4 + 3] & 0xff;
			int t0 = Bf8.Mul(s0, 0x02) ^ Bf8.Mul(s1, 0x03) ^ s2 ^ s3;
			int t1 = s0 ^ Bf8.Mul(s1, 0x02) ^ Bf8.Mul(s2, 0x03) ^ s3;
			int t2 = s0 ^ s1 ^ Bf8.Mul(s2, 0x02) ^ Bf8.Mul(s3, 0x03);
			int t3 = Bf8.Mul(s0, 0x03) ^ s1 ^ s2 ^ Bf8.Mul(s3, 0x02);
			state[c * 4] = (byte)t0;
			state[c * 4 + 1] = (byte)t1;
			state[c * 4 + 2] = (byte)t2;
			state[c * 4 + 3] = (byte)t3;
		}
	}

	/// <summary>
	/// Compute the FAEST <c>invnorm</c> of one byte: extract bits 0, 6, 7, 2 of
	/// <c>inv(x)^17</c> and pack them into a 4-bit nibble. Used by the witness
	/// extension's odd-round saves. faest-ref: <c>invnorm</c>, aes.c:207.
	/// </summary>
	internal static int Invnorm(int @in) {
		int xInv = Bf8.Inv(@in);
		int x17 = xInv;
		for (int i = 0; i < 4; i++) {
			x17 = Bf8.Square(x17);
		}
		x17 = Bf8.Mul(x17, xInv);
		int y = 0;
		y |= ((x17 >>> 0) & 1) << 0;
		y |= ((x17 >>> 6) & 1) << 1;
		y |= ((x17 >>> 7) & 1) << 2;
		y |= ((x17 >>> 2) & 1) << 3;
		return y;
	}

	/// <summary>
	/// Pack <c>invnorm</c> nibbles of consecutive byte pairs of <c>state</c>
	/// into <c>dst</c>, returning the byte count written (<c>blockWords * 2</c>).
	/// faest-ref: <c>store_invnorm_state</c>, aes.c:226.
	/// </summary>
	internal static int StoreInvnormState(byte[] dst, int dstOff, byte[] state, int blockWords) {
		int written = 0;
		for (int i = 0; i < blockWords * 4; i += 2, ++written) {
			int lo = Invnorm(state[i] & 0xff);
			int hi = Invnorm(state[i + 1] & 0xff);
			dst[dstOff + written] = (byte)((hi << 4) | lo);
		}
		return written;
	}

	/// <summary>Copy the raw state bytes into <c>dst</c>, returning bytes written.</summary>
	internal static int StoreState(byte[] dst, int dstOff, byte[] state, int blockWords) {
		int len = blockWords * 4;
		JavaSystem.Arraycopy(state, 0, dst, dstOff, len);
		return len;
	}

	// ----- Convenience wrappers matching the upstream aesX_encrypt_block / rijndaelX_encrypt_block. -----
	/// <summary>Encrypt a 16-byte block under an AES-128 key.</summary>
	internal static void Aes128EncryptBlock(byte[] key, int keyOff, byte[] @in, int inOff, byte[] @out, int outOff) {
		byte[] rk = new byte[(ROUNDS_128 + 1) * AES_BLOCK_WORDS * 4];
		ExpandKey(rk, key, keyOff, KEY_WORDS_128, AES_BLOCK_WORDS, ROUNDS_128);
		byte[] state = new byte[AES_BLOCK_WORDS * 4];
		JavaSystem.Arraycopy(@in, inOff, state, 0, AES_BLOCK_WORDS * 4);
		Encrypt(state, rk, AES_BLOCK_WORDS, ROUNDS_128);
		JavaSystem.Arraycopy(state, 0, @out, outOff, AES_BLOCK_WORDS * 4);
	}

	/// <summary>Encrypt a 16-byte block under an AES-192 key.</summary>
	internal static void Aes192EncryptBlock(byte[] key, int keyOff, byte[] @in, int inOff, byte[] @out, int outOff) {
		byte[] rk = new byte[(ROUNDS_192 + 1) * AES_BLOCK_WORDS * 4];
		ExpandKey(rk, key, keyOff, KEY_WORDS_192, AES_BLOCK_WORDS, ROUNDS_192);
		byte[] state = new byte[AES_BLOCK_WORDS * 4];
		JavaSystem.Arraycopy(@in, inOff, state, 0, AES_BLOCK_WORDS * 4);
		Encrypt(state, rk, AES_BLOCK_WORDS, ROUNDS_192);
		JavaSystem.Arraycopy(state, 0, @out, outOff, AES_BLOCK_WORDS * 4);
	}

	/// <summary>Encrypt a 16-byte block under an AES-256 key.</summary>
	internal static void Aes256EncryptBlock(byte[] key, int keyOff, byte[] @in, int inOff, byte[] @out, int outOff) {
		byte[] rk = new byte[(ROUNDS_256 + 1) * AES_BLOCK_WORDS * 4];
		ExpandKey(rk, key, keyOff, KEY_WORDS_256, AES_BLOCK_WORDS, ROUNDS_256);
		byte[] state = new byte[AES_BLOCK_WORDS * 4];
		JavaSystem.Arraycopy(@in, inOff, state, 0, AES_BLOCK_WORDS * 4);
		Encrypt(state, rk, AES_BLOCK_WORDS, ROUNDS_256);
		JavaSystem.Arraycopy(state, 0, @out, outOff, AES_BLOCK_WORDS * 4);
	}

	/// <summary>Encrypt a 24-byte Rijndael-192 block under a 192-bit key.</summary>
	internal static void Rijndael192EncryptBlock(byte[] key, int keyOff, byte[] @in, int inOff, byte[] @out, int outOff) {
		byte[] rk = new byte[(ROUNDS_192 + 1) * RIJNDAEL_BLOCK_WORDS_192 * 4];
		ExpandKey(rk, key, keyOff, KEY_WORDS_192, RIJNDAEL_BLOCK_WORDS_192, ROUNDS_192);
		byte[] state = new byte[RIJNDAEL_BLOCK_WORDS_192 * 4];
		JavaSystem.Arraycopy(@in, inOff, state, 0, RIJNDAEL_BLOCK_WORDS_192 * 4);
		Encrypt(state, rk, RIJNDAEL_BLOCK_WORDS_192, ROUNDS_192);
		JavaSystem.Arraycopy(state, 0, @out, outOff, RIJNDAEL_BLOCK_WORDS_192 * 4);
	}

	/// <summary>Encrypt a 32-byte Rijndael-256 block under a 256-bit key.</summary>
	internal static void Rijndael256EncryptBlock(byte[] key, int keyOff, byte[] @in, int inOff, byte[] @out, int outOff) {
		byte[] rk = new byte[(ROUNDS_256 + 1) * RIJNDAEL_BLOCK_WORDS_256 * 4];
		ExpandKey(rk, key, keyOff, KEY_WORDS_256, RIJNDAEL_BLOCK_WORDS_256, ROUNDS_256);
		byte[] state = new byte[RIJNDAEL_BLOCK_WORDS_256 * 4];
		JavaSystem.Arraycopy(@in, inOff, state, 0, RIJNDAEL_BLOCK_WORDS_256 * 4);
		Encrypt(state, rk, RIJNDAEL_BLOCK_WORDS_256, ROUNDS_256);
		JavaSystem.Arraycopy(state, 0, @out, outOff, RIJNDAEL_BLOCK_WORDS_256 * 4);
	}
}
