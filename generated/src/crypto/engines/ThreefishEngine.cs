namespace Org.BouncyCastle.Crypto.Engines;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using DataLengthException = Org.BouncyCastle.Crypto.DataLengthException;
using DefaultServiceProperties = Org.BouncyCastle.Crypto.Constraints.DefaultServiceProperties;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using TweakableBlockCipherParameters = Org.BouncyCastle.Crypto.Parameters.TweakableBlockCipherParameters;

/// <summary>
/// Implementation of the Threefish tweakable large block cipher in 256, 512 and 1024 bit block
/// sizes.
/// </summary>
/// <remarks>
/// <para>
/// This is the 1.3 version of Threefish defined in the Skein hash function submission to the NIST
/// SHA-3 competition in October 2010.
/// </para><para>
/// Threefish was designed by Niels Ferguson - Stefan Lucks - Bruce Schneier - Doug Whiting - Mihir
/// Bellare - Tadayoshi Kohno - Jon Callas - Jesse Walker.
/// </para><para>
/// This implementation inlines all round functions, unrolls 8 rounds, and uses 1.2k of static tables
/// to speed up key schedule injection.
/// 2 x block size state is retained by each cipher instance.</para>
/// </remarks>
public partial class ThreefishEngine : IBlockCipher {
	/// <summary>256 bit block size - Threefish-256</summary>
	public const int Blocksize256 = 256;

	/// <summary>512 bit block size - Threefish-512</summary>
	public const int Blocksize512 = 512;

	/// <summary>1024 bit block size - Threefish-1024</summary>
	public const int Blocksize1024 = 1024;

	/// <summary>Size of the tweak in bytes (always 128 bit/16 bytes)</summary>
	private const int TWEAK_SIZE_BYTES = 16;

	private const int TWEAK_SIZE_WORDS = TWEAK_SIZE_BYTES / 8;

	/// <summary>Rounds in Threefish-256</summary>
	private const int ROUNDS_256 = 72;

	/// <summary>Rounds in Threefish-512</summary>
	private const int ROUNDS_512 = 72;

	/// <summary>Rounds in Threefish-1024</summary>
	private const int ROUNDS_1024 = 80;

	/// <summary>Max rounds of any of the variants</summary>
	private const int MAX_ROUNDS = ROUNDS_1024;

	/// <summary>Key schedule parity constant</summary>
	private const long C_240 = 0x1BD11BDAA9FC1A22L;

	/* Pre-calculated modulo arithmetic tables for key schedule lookups */
	private static int[] MOD9;

	private static int[] MOD17;

	private static int[] MOD5;

	private static int[] MOD3;

	/// <summary>Block size in bytes</summary>
	private int blocksizeBytes;

	/// <summary>Block size in 64 bit words</summary>
	private int blocksizeWords;

	/// <summary>Buffer for byte oriented processBytes to call internal word API</summary>
	private long[] currentBlock;

	/// <summary>Tweak bytes (2 byte t1,t2, calculated t3 and repeat of t1,t2 for modulo free lookup</summary>
	private long[] t = new long[5];

	/// <summary>Key schedule words</summary>
	private long[] kw;

	/// <summary>The internal cipher implementation (varies by blocksize)</summary>
	private ThreefishEngine.ThreefishCipher cipher;

	private bool forEncryption;

	/// <summary>Constructs a new Threefish cipher, with a specified block size.</summary>
	/// <param name="blocksizeBits">
	/// the block size in bits, one of <see cref="ThreefishEngine.Blocksize256"/>, <see cref="ThreefishEngine.Blocksize512"/>,
	///                      <see cref="ThreefishEngine.Blocksize1024"/>.
	/// </param>
	public ThreefishEngine(int blocksizeBits) {
		this.blocksizeBytes = (blocksizeBits / 8);
		this.blocksizeWords = (this.blocksizeBytes / 8);
		this.currentBlock = new long[blocksizeWords];
		/*
		 * Provide room for original key words, extended key word and repeat of key words for modulo
		 * free lookup of key schedule words.
		 */
		this.kw = new long[2 * blocksizeWords + 1];
		switch (blocksizeBits) {
		case Blocksize256:
			cipher = new ThreefishEngine.Threefish256Cipher((ulong[])(object)(kw), (ulong[])(object)(t));
			break;
		case Blocksize512:
			cipher = new ThreefishEngine.Threefish512Cipher((ulong[])(object)(kw), (ulong[])(object)(t));
			break;
		case Blocksize1024:
			cipher = new ThreefishEngine.Threefish1024Cipher((ulong[])(object)(kw), (ulong[])(object)(t));
			break;
		default:
			throw new System.ArgumentException("Invalid blocksize - Threefish is defined with block size of 256, 512, or 1024 bits");
		}
	}

	/// <summary>Initialise the engine.</summary>
	/// <param name="params">
	/// an instance of <see cref="TweakableBlockCipherParameters"/>, or <see cref="KeyParameter"/> (to
	///               use a 0 tweak)
	/// </param>
	public virtual void Init(bool forEncryption, ICipherParameters @params) {
		byte[] keyBytes;
		byte[] tweakBytes;
		if (@params is TweakableBlockCipherParameters) {
			TweakableBlockCipherParameters tParams = (TweakableBlockCipherParameters)@params;
			keyBytes = tParams.Key.Key;
			tweakBytes = tParams.Tweak;
		}
		else if (@params is KeyParameter) {
			keyBytes = ((KeyParameter)@params).Key;
			tweakBytes = null;
		}
		else {
			throw new System.ArgumentException("Invalid parameter passed to Threefish init - " + @params.GetType().GetName());
		}
		long[] keyWords = null;
		long[] tweakWords = null;
		if (keyBytes != null) {
			if (keyBytes.Length != this.blocksizeBytes) {
				throw new System.ArgumentException("Threefish key must be same size as block (" + blocksizeBytes + " bytes)");
			}
			keyWords = new long[blocksizeWords];
			Pack.LittleEndianToLong(keyBytes, 0, keyWords);
		}
		if (tweakBytes != null) {
			if (tweakBytes.Length != TWEAK_SIZE_BYTES) {
				throw new System.ArgumentException("Threefish tweak must be " + TWEAK_SIZE_BYTES + " bytes");
			}
			tweakWords = new long[2];
			Pack.LittleEndianToLong(tweakBytes, 0, tweakWords);
		}
		Init(forEncryption, keyWords, tweakWords);
		CryptoServicesRegistrar.CheckConstraints(new DefaultServiceProperties(this.AlgorithmName, 256, @params, Utils.GetPurpose(forEncryption)));
	}

	/// <summary>Initialise the engine, specifying the key and tweak directly.</summary>
	/// <param name="forEncryption">the cipher mode.</param>
	/// <param name="key">the words of the key, or <c>null</c> to use the current key.</param>
	/// <param name="tweak">the 2 word (128 bit) tweak, or <c>null</c> to use the current tweak.</param>
	public virtual void Init(bool forEncryption, long[] key, long[] tweak) {
		this.forEncryption = forEncryption;
		if (key != null) {
			SetKey(key);
		}
		if (tweak != null) {
			SetTweak(tweak);
		}
	}

	private void SetKey(long[] key) {
		if (key.Length != this.blocksizeWords) {
			throw new System.ArgumentException("Threefish key must be same size as block (" + blocksizeWords + " words)");
		}
		/*
		 * Full subkey schedule is deferred to execution to avoid per cipher overhead (10k for 512,
		 * 20k for 1024).
		 *
		 * Key and tweak word sequences are repeated, and static MOD17/MOD9/MOD5/MOD3 calculations
		 * used, to avoid expensive mod computations during cipher operation.
		 */
		long knw = C_240;
		for (int i = 0; i < blocksizeWords; i++) {
			kw[i] = key[i];
			knw = knw ^ kw[i];
		}
		kw[blocksizeWords] = knw;
		JavaSystem.Arraycopy(kw, 0, kw, blocksizeWords + 1, blocksizeWords);
	}

	private void SetTweak(long[] tweak) {
		if (tweak.Length != TWEAK_SIZE_WORDS) {
			throw new System.ArgumentException("Tweak must be " + TWEAK_SIZE_WORDS + " words.");
		}
		/*
		 * Tweak schedule partially repeated to avoid mod computations during cipher operation
		 */
		t[0] = tweak[0];
		t[1] = tweak[1];
		t[2] = t[0] ^ t[1];
		t[3] = t[0];
		t[4] = t[1];
	}

	public virtual string AlgorithmName {
		get {
			return "Threefish-" + (blocksizeBytes * 8);
		}
	}

	public virtual int GetBlockSize() {
		return blocksizeBytes;
	}

	public virtual void Reset() {
	}

	public virtual int ProcessBlock(byte[] @in, int inOff, byte[] @out, int outOff) {
		if ((inOff + blocksizeBytes) > @in.Length) {
			throw new DataLengthException("Input buffer too short");
		}
		if ((outOff + blocksizeBytes) > @out.Length) {
			throw new OutputLengthException("Output buffer too short");
		}
		Pack.LittleEndianToLong(@in, inOff, currentBlock);
		ProcessBlock(this.currentBlock, this.currentBlock);
		Pack.LongToLittleEndian(currentBlock, @out, outOff);
		return blocksizeBytes;
	}

	/// <summary>Process a block of data represented as 64 bit words.</summary>
	/// <param name="in">a block sized buffer of words to process.</param>
	/// <param name="out">a block sized buffer of words to receive the output of the operation.</param>
	/// <returns>the number of 8 byte words processed (which will be the same as the block size).</returns>
	/// <exception cref="DataLengthException">if either the input or output is not block sized.</exception>
	/// <remarks>Throws <c>IllegalStateException</c> if this engine is not initialised.</remarks>
	public virtual int ProcessBlock(long[] @in, long[] @out) {
		if (kw[blocksizeWords] == 0) {
			throw new System.InvalidOperationException("Threefish engine not initialised");
		}
		if (@in.Length != blocksizeWords) {
			throw new DataLengthException("Input buffer too short");
		}
		if (@out.Length != blocksizeWords) {
			throw new OutputLengthException("Output buffer too short");
		}
		if (forEncryption) {
			cipher.EncryptBlock((ulong[])(object)(@in), (ulong[])(object)(@out));
		}
		else {
			cipher.DecryptBlock((ulong[])(object)(@in), (ulong[])(object)(@out));
		}
		return blocksizeWords;
	}

	/// <summary>Read a single 64 bit word from input in LSB first order.</summary>
	/// <remarks>Deprecated. Will be removed</remarks>
	public static long BytesToWord(byte[] bytes, int off) {
		return Pack.LittleEndianToLong(bytes, off);
	}

	/// <summary>Write a 64 bit word to output in LSB first order.</summary>
	/// <remarks>Deprecated. Will be removed</remarks>
	public static void WordToBytes(long word, byte[] bytes, int off) {
		Pack.LongToLittleEndian(word, bytes, off);
	}

	/// <summary>Rotate left + xor part of the mix operation.</summary>
	// Package protected for efficient access from inner class
	internal static long RotlXor(long x, int n, long xor) {
		return ((x << n) | (x >>> -n)) ^ xor;
	}

	/// <summary>Rotate xor + rotate right part of the unmix operation.</summary>
	// Package protected for efficient access from inner class
	internal static long XorRotr(long x, int n, long xor) {
		long xored = x ^ xor;
		return (xored >>> n) | (xored << -n);
	}

	internal abstract partial class ThreefishCipher {
		/// <summary>The extended + repeated tweak words</summary>
		protected readonly long[] t;

		/// <summary>The extended + repeated key words</summary>
		protected readonly long[] kw;

		protected ThreefishCipher(ulong[] kw, ulong[] t) {
			long[] kw_ = ((long[])(object)kw);
			long[] t_ = ((long[])(object)t);
			this.kw = kw_;
			this.t = t_;
		}

		public abstract void EncryptBlock(ulong[] block, ulong[] @out);

		public abstract void DecryptBlock(ulong[] block, ulong[] @out);
	}

	internal sealed partial class Threefish256Cipher : ThreefishEngine.ThreefishCipher {
		/// <summary>Mix rotation constants defined in Skein 1.3 specification</summary>
		internal const int ROTATION_0_0 = 14;

		internal const int ROTATION_0_1 = 16;

		internal const int ROTATION_1_0 = 52;

		internal const int ROTATION_1_1 = 57;

		internal const int ROTATION_2_0 = 23;

		internal const int ROTATION_2_1 = 40;

		internal const int ROTATION_3_0 = 5;

		internal const int ROTATION_3_1 = 37;

		internal const int ROTATION_4_0 = 25;

		internal const int ROTATION_4_1 = 33;

		internal const int ROTATION_5_0 = 46;

		internal const int ROTATION_5_1 = 12;

		internal const int ROTATION_6_0 = 58;

		internal const int ROTATION_6_1 = 22;

		internal const int ROTATION_7_0 = 32;

		internal const int ROTATION_7_1 = 32;

		public Threefish256Cipher(ulong[] kw, ulong[] t) : base((ulong[])(object)(((long[])(object)kw)), (ulong[])(object)(((long[])(object)t))) {
			long[] kw_ = ((long[])(object)kw);
			long[] t_ = ((long[])(object)t);
		}

		public override void EncryptBlock(ulong[] block, ulong[] @out) {
			long[] block_ = ((long[])(object)block);
			long[] out_ = ((long[])(object)@out);
			long[] kw = this.kw;
			long[] t = this.t;
			int[] mod5 = MOD5;
			int[] mod3 = MOD3;
			/* Help the JIT avoid index bounds checks */
			if (kw.Length != 9) {
				throw new System.ArgumentException();
			}
			if (t.Length != 5) {
				throw new System.ArgumentException();
			}
			/*
			 * Read 4 words of plaintext data, not using arrays for cipher state
			 */
			long b0 = block_[0];
			long b1 = block_[1];
			long b2 = block_[2];
			long b3 = block_[3];
			/*
			 * First subkey injection.
			 */
			b0 += kw[0];
			b1 += kw[1] + t[0];
			b2 += kw[2] + t[1];
			b3 += kw[3];
			/*
			 * Rounds loop, unrolled to 8 rounds per iteration.
			 *
			 * Unrolling to multiples of 4 avoids the mod 4 check for key injection, and allows
			 * inlining of the permutations, which cycle every of 2 rounds (avoiding array
			 * index/lookup).
			 *
			 * Unrolling to multiples of 8 avoids the mod 8 rotation constant lookup, and allows
			 * inlining constant rotation values (avoiding array index/lookup).
			 */
			for (int d = 1; d < (ROUNDS_256 / 4); d += 2) {
				int dm5 = mod5[d];
				int dm3 = mod3[d];
				/*
				 * 4 rounds of mix and permute.
				 *
				 * Permute schedule has a 2 round cycle, so permutes are inlined in the mix
				 * operations in each 4 round block.
				 */
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_0_0, b0 += b1);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_0_1, b2 += b3);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_1_0, b0 += b3);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_1_1, b2 += b1);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_2_0, b0 += b1);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_2_1, b2 += b3);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_3_0, b0 += b3);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_3_1, b2 += b1);
				/*
				 * Subkey injection for first 4 rounds.
				 */
				b0 += kw[dm5];
				b1 += kw[dm5 + 1] + t[dm3];
				b2 += kw[dm5 + 2] + t[dm3 + 1];
				b3 += kw[dm5 + 3] + d;
				/*
				 * 4 more rounds of mix/permute
				 */
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_4_0, b0 += b1);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_4_1, b2 += b3);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_5_0, b0 += b3);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_5_1, b2 += b1);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_6_0, b0 += b1);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_6_1, b2 += b3);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_7_0, b0 += b3);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_7_1, b2 += b1);
				/*
				 * Subkey injection for next 4 rounds.
				 */
				b0 += kw[dm5 + 1];
				b1 += kw[dm5 + 2] + t[dm3 + 1];
				b2 += kw[dm5 + 3] + t[dm3 + 2];
				b3 += kw[dm5 + 4] + d + 1;
			}
			/*
			 * Output cipher state.
			 */
			out_[0] = b0;
			out_[1] = b1;
			out_[2] = b2;
			out_[3] = b3;
		}

		public override void DecryptBlock(ulong[] block, ulong[] state) {
			long[] block_ = ((long[])(object)block);
			long[] state_ = ((long[])(object)state);
			long[] kw = this.kw;
			long[] t = this.t;
			int[] mod5 = MOD5;
			int[] mod3 = MOD3;
			/* Help the JIT avoid index bounds checks */
			if (kw.Length != 9) {
				throw new System.ArgumentException();
			}
			if (t.Length != 5) {
				throw new System.ArgumentException();
			}
			long b0 = block_[0];
			long b1 = block_[1];
			long b2 = block_[2];
			long b3 = block_[3];
			for (int d = (ROUNDS_256 / 4) - 1; d >= 1; d -= 2) {
				int dm5 = mod5[d];
				int dm3 = mod3[d];
				/* Reverse key injection for second 4 rounds */
				b0 -= kw[dm5 + 1];
				b1 -= kw[dm5 + 2] + t[dm3 + 1];
				b2 -= kw[dm5 + 3] + t[dm3 + 2];
				b3 -= kw[dm5 + 4] + d + 1;
				/* Reverse second 4 mix/permute rounds */
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_7_0, b0);
				b0 -= b3;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_7_1, b2);
				b2 -= b1;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_6_0, b0);
				b0 -= b1;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_6_1, b2);
				b2 -= b3;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_5_0, b0);
				b0 -= b3;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_5_1, b2);
				b2 -= b1;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_4_0, b0);
				b0 -= b1;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_4_1, b2);
				b2 -= b3;
				/* Reverse key injection for first 4 rounds */
				b0 -= kw[dm5];
				b1 -= kw[dm5 + 1] + t[dm3];
				b2 -= kw[dm5 + 2] + t[dm3 + 1];
				b3 -= kw[dm5 + 3] + d;
				/* Reverse first 4 mix/permute rounds */
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_3_0, b0);
				b0 -= b3;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_3_1, b2);
				b2 -= b1;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_2_0, b0);
				b0 -= b1;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_2_1, b2);
				b2 -= b3;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_1_0, b0);
				b0 -= b3;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_1_1, b2);
				b2 -= b1;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_0_0, b0);
				b0 -= b1;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_0_1, b2);
				b2 -= b3;
			}
			/*
			 * First subkey uninjection.
			 */
			b0 -= kw[0];
			b1 -= kw[1] + t[0];
			b2 -= kw[2] + t[1];
			b3 -= kw[3];
			/*
			 * Output cipher state.
			 */
			state_[0] = b0;
			state_[1] = b1;
			state_[2] = b2;
			state_[3] = b3;
		}
	}

	internal sealed partial class Threefish512Cipher : ThreefishEngine.ThreefishCipher {
		/// <summary>Mix rotation constants defined in Skein 1.3 specification</summary>
		internal const int ROTATION_0_0 = 46;

		internal const int ROTATION_0_1 = 36;

		internal const int ROTATION_0_2 = 19;

		internal const int ROTATION_0_3 = 37;

		internal const int ROTATION_1_0 = 33;

		internal const int ROTATION_1_1 = 27;

		internal const int ROTATION_1_2 = 14;

		internal const int ROTATION_1_3 = 42;

		internal const int ROTATION_2_0 = 17;

		internal const int ROTATION_2_1 = 49;

		internal const int ROTATION_2_2 = 36;

		internal const int ROTATION_2_3 = 39;

		internal const int ROTATION_3_0 = 44;

		internal const int ROTATION_3_1 = 9;

		internal const int ROTATION_3_2 = 54;

		internal const int ROTATION_3_3 = 56;

		internal const int ROTATION_4_0 = 39;

		internal const int ROTATION_4_1 = 30;

		internal const int ROTATION_4_2 = 34;

		internal const int ROTATION_4_3 = 24;

		internal const int ROTATION_5_0 = 13;

		internal const int ROTATION_5_1 = 50;

		internal const int ROTATION_5_2 = 10;

		internal const int ROTATION_5_3 = 17;

		internal const int ROTATION_6_0 = 25;

		internal const int ROTATION_6_1 = 29;

		internal const int ROTATION_6_2 = 39;

		internal const int ROTATION_6_3 = 43;

		internal const int ROTATION_7_0 = 8;

		internal const int ROTATION_7_1 = 35;

		internal const int ROTATION_7_2 = 56;

		internal const int ROTATION_7_3 = 22;

		protected internal Threefish512Cipher(ulong[] kw, ulong[] t) : base((ulong[])(object)(((long[])(object)kw)), (ulong[])(object)(((long[])(object)t))) {
			long[] kw_ = ((long[])(object)kw);
			long[] t_ = ((long[])(object)t);
		}

		public override void EncryptBlock(ulong[] block, ulong[] @out) {
			long[] block_ = ((long[])(object)block);
			long[] out_ = ((long[])(object)@out);
			long[] kw = this.kw;
			long[] t = this.t;
			int[] mod9 = MOD9;
			int[] mod3 = MOD3;
			/* Help the JIT avoid index bounds checks */
			if (kw.Length != 17) {
				throw new System.ArgumentException();
			}
			if (t.Length != 5) {
				throw new System.ArgumentException();
			}
			/*
			 * Read 8 words of plaintext data, not using arrays for cipher state
			 */
			long b0 = block_[0];
			long b1 = block_[1];
			long b2 = block_[2];
			long b3 = block_[3];
			long b4 = block_[4];
			long b5 = block_[5];
			long b6 = block_[6];
			long b7 = block_[7];
			/*
			 * First subkey injection.
			 */
			b0 += kw[0];
			b1 += kw[1];
			b2 += kw[2];
			b3 += kw[3];
			b4 += kw[4];
			b5 += kw[5] + t[0];
			b6 += kw[6] + t[1];
			b7 += kw[7];
			/*
			 * Rounds loop, unrolled to 8 rounds per iteration.
			 *
			 * Unrolling to multiples of 4 avoids the mod 4 check for key injection, and allows
			 * inlining of the permutations, which cycle every of 4 rounds (avoiding array
			 * index/lookup).
			 *
			 * Unrolling to multiples of 8 avoids the mod 8 rotation constant lookup, and allows
			 * inlining constant rotation values (avoiding array index/lookup).
			 */
			for (int d = 1; d < (ROUNDS_512 / 4); d += 2) {
				int dm9 = mod9[d];
				int dm3 = mod3[d];
				/*
				 * 4 rounds of mix and permute.
				 *
				 * Permute schedule has a 4 round cycle, so permutes are inlined in the mix
				 * operations in each 4 round block.
				 */
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_0_0, b0 += b1);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_0_1, b2 += b3);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_0_2, b4 += b5);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_0_3, b6 += b7);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_1_0, b2 += b1);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_1_1, b4 += b7);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_1_2, b6 += b5);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_1_3, b0 += b3);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_2_0, b4 += b1);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_2_1, b6 += b3);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_2_2, b0 += b5);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_2_3, b2 += b7);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_3_0, b6 += b1);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_3_1, b0 += b7);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_3_2, b2 += b5);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_3_3, b4 += b3);
				/*
				 * Subkey injection for first 4 rounds.
				 */
				b0 += kw[dm9];
				b1 += kw[dm9 + 1];
				b2 += kw[dm9 + 2];
				b3 += kw[dm9 + 3];
				b4 += kw[dm9 + 4];
				b5 += kw[dm9 + 5] + t[dm3];
				b6 += kw[dm9 + 6] + t[dm3 + 1];
				b7 += kw[dm9 + 7] + d;
				/*
				 * 4 more rounds of mix/permute
				 */
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_4_0, b0 += b1);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_4_1, b2 += b3);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_4_2, b4 += b5);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_4_3, b6 += b7);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_5_0, b2 += b1);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_5_1, b4 += b7);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_5_2, b6 += b5);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_5_3, b0 += b3);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_6_0, b4 += b1);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_6_1, b6 += b3);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_6_2, b0 += b5);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_6_3, b2 += b7);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_7_0, b6 += b1);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_7_1, b0 += b7);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_7_2, b2 += b5);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_7_3, b4 += b3);
				/*
				 * Subkey injection for next 4 rounds.
				 */
				b0 += kw[dm9 + 1];
				b1 += kw[dm9 + 2];
				b2 += kw[dm9 + 3];
				b3 += kw[dm9 + 4];
				b4 += kw[dm9 + 5];
				b5 += kw[dm9 + 6] + t[dm3 + 1];
				b6 += kw[dm9 + 7] + t[dm3 + 2];
				b7 += kw[dm9 + 8] + d + 1;
			}
			/*
			 * Output cipher state.
			 */
			out_[0] = b0;
			out_[1] = b1;
			out_[2] = b2;
			out_[3] = b3;
			out_[4] = b4;
			out_[5] = b5;
			out_[6] = b6;
			out_[7] = b7;
		}

		public override void DecryptBlock(ulong[] block, ulong[] state) {
			long[] block_ = ((long[])(object)block);
			long[] state_ = ((long[])(object)state);
			long[] kw = this.kw;
			long[] t = this.t;
			int[] mod9 = MOD9;
			int[] mod3 = MOD3;
			/* Help the JIT avoid index bounds checks */
			if (kw.Length != 17) {
				throw new System.ArgumentException();
			}
			if (t.Length != 5) {
				throw new System.ArgumentException();
			}
			long b0 = block_[0];
			long b1 = block_[1];
			long b2 = block_[2];
			long b3 = block_[3];
			long b4 = block_[4];
			long b5 = block_[5];
			long b6 = block_[6];
			long b7 = block_[7];
			for (int d = (ROUNDS_512 / 4) - 1; d >= 1; d -= 2) {
				int dm9 = mod9[d];
				int dm3 = mod3[d];
				/* Reverse key injection for second 4 rounds */
				b0 -= kw[dm9 + 1];
				b1 -= kw[dm9 + 2];
				b2 -= kw[dm9 + 3];
				b3 -= kw[dm9 + 4];
				b4 -= kw[dm9 + 5];
				b5 -= kw[dm9 + 6] + t[dm3 + 1];
				b6 -= kw[dm9 + 7] + t[dm3 + 2];
				b7 -= kw[dm9 + 8] + d + 1;
				/* Reverse second 4 mix/permute rounds */
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_7_0, b6);
				b6 -= b1;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_7_1, b0);
				b0 -= b7;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_7_2, b2);
				b2 -= b5;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_7_3, b4);
				b4 -= b3;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_6_0, b4);
				b4 -= b1;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_6_1, b6);
				b6 -= b3;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_6_2, b0);
				b0 -= b5;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_6_3, b2);
				b2 -= b7;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_5_0, b2);
				b2 -= b1;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_5_1, b4);
				b4 -= b7;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_5_2, b6);
				b6 -= b5;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_5_3, b0);
				b0 -= b3;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_4_0, b0);
				b0 -= b1;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_4_1, b2);
				b2 -= b3;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_4_2, b4);
				b4 -= b5;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_4_3, b6);
				b6 -= b7;
				/* Reverse key injection for first 4 rounds */
				b0 -= kw[dm9];
				b1 -= kw[dm9 + 1];
				b2 -= kw[dm9 + 2];
				b3 -= kw[dm9 + 3];
				b4 -= kw[dm9 + 4];
				b5 -= kw[dm9 + 5] + t[dm3];
				b6 -= kw[dm9 + 6] + t[dm3 + 1];
				b7 -= kw[dm9 + 7] + d;
				/* Reverse first 4 mix/permute rounds */
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_3_0, b6);
				b6 -= b1;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_3_1, b0);
				b0 -= b7;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_3_2, b2);
				b2 -= b5;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_3_3, b4);
				b4 -= b3;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_2_0, b4);
				b4 -= b1;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_2_1, b6);
				b6 -= b3;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_2_2, b0);
				b0 -= b5;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_2_3, b2);
				b2 -= b7;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_1_0, b2);
				b2 -= b1;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_1_1, b4);
				b4 -= b7;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_1_2, b6);
				b6 -= b5;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_1_3, b0);
				b0 -= b3;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_0_0, b0);
				b0 -= b1;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_0_1, b2);
				b2 -= b3;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_0_2, b4);
				b4 -= b5;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_0_3, b6);
				b6 -= b7;
			}
			/*
			 * First subkey uninjection.
			 */
			b0 -= kw[0];
			b1 -= kw[1];
			b2 -= kw[2];
			b3 -= kw[3];
			b4 -= kw[4];
			b5 -= kw[5] + t[0];
			b6 -= kw[6] + t[1];
			b7 -= kw[7];
			/*
			 * Output cipher state.
			 */
			state_[0] = b0;
			state_[1] = b1;
			state_[2] = b2;
			state_[3] = b3;
			state_[4] = b4;
			state_[5] = b5;
			state_[6] = b6;
			state_[7] = b7;
		}
	}

	internal sealed partial class Threefish1024Cipher : ThreefishEngine.ThreefishCipher {
		/// <summary>Mix rotation constants defined in Skein 1.3 specification</summary>
		internal const int ROTATION_0_0 = 24;

		internal const int ROTATION_0_1 = 13;

		internal const int ROTATION_0_2 = 8;

		internal const int ROTATION_0_3 = 47;

		internal const int ROTATION_0_4 = 8;

		internal const int ROTATION_0_5 = 17;

		internal const int ROTATION_0_6 = 22;

		internal const int ROTATION_0_7 = 37;

		internal const int ROTATION_1_0 = 38;

		internal const int ROTATION_1_1 = 19;

		internal const int ROTATION_1_2 = 10;

		internal const int ROTATION_1_3 = 55;

		internal const int ROTATION_1_4 = 49;

		internal const int ROTATION_1_5 = 18;

		internal const int ROTATION_1_6 = 23;

		internal const int ROTATION_1_7 = 52;

		internal const int ROTATION_2_0 = 33;

		internal const int ROTATION_2_1 = 4;

		internal const int ROTATION_2_2 = 51;

		internal const int ROTATION_2_3 = 13;

		internal const int ROTATION_2_4 = 34;

		internal const int ROTATION_2_5 = 41;

		internal const int ROTATION_2_6 = 59;

		internal const int ROTATION_2_7 = 17;

		internal const int ROTATION_3_0 = 5;

		internal const int ROTATION_3_1 = 20;

		internal const int ROTATION_3_2 = 48;

		internal const int ROTATION_3_3 = 41;

		internal const int ROTATION_3_4 = 47;

		internal const int ROTATION_3_5 = 28;

		internal const int ROTATION_3_6 = 16;

		internal const int ROTATION_3_7 = 25;

		internal const int ROTATION_4_0 = 41;

		internal const int ROTATION_4_1 = 9;

		internal const int ROTATION_4_2 = 37;

		internal const int ROTATION_4_3 = 31;

		internal const int ROTATION_4_4 = 12;

		internal const int ROTATION_4_5 = 47;

		internal const int ROTATION_4_6 = 44;

		internal const int ROTATION_4_7 = 30;

		internal const int ROTATION_5_0 = 16;

		internal const int ROTATION_5_1 = 34;

		internal const int ROTATION_5_2 = 56;

		internal const int ROTATION_5_3 = 51;

		internal const int ROTATION_5_4 = 4;

		internal const int ROTATION_5_5 = 53;

		internal const int ROTATION_5_6 = 42;

		internal const int ROTATION_5_7 = 41;

		internal const int ROTATION_6_0 = 31;

		internal const int ROTATION_6_1 = 44;

		internal const int ROTATION_6_2 = 47;

		internal const int ROTATION_6_3 = 46;

		internal const int ROTATION_6_4 = 19;

		internal const int ROTATION_6_5 = 42;

		internal const int ROTATION_6_6 = 44;

		internal const int ROTATION_6_7 = 25;

		internal const int ROTATION_7_0 = 9;

		internal const int ROTATION_7_1 = 48;

		internal const int ROTATION_7_2 = 35;

		internal const int ROTATION_7_3 = 52;

		internal const int ROTATION_7_4 = 23;

		internal const int ROTATION_7_5 = 31;

		internal const int ROTATION_7_6 = 37;

		internal const int ROTATION_7_7 = 20;

		public Threefish1024Cipher(ulong[] kw, ulong[] t) : base((ulong[])(object)(((long[])(object)kw)), (ulong[])(object)(((long[])(object)t))) {
			long[] kw_ = ((long[])(object)kw);
			long[] t_ = ((long[])(object)t);
		}

		public override void EncryptBlock(ulong[] block, ulong[] @out) {
			long[] block_ = ((long[])(object)block);
			long[] out_ = ((long[])(object)@out);
			long[] kw = this.kw;
			long[] t = this.t;
			int[] mod17 = MOD17;
			int[] mod3 = MOD3;
			/* Help the JIT avoid index bounds checks */
			if (kw.Length != 33) {
				throw new System.ArgumentException();
			}
			if (t.Length != 5) {
				throw new System.ArgumentException();
			}
			/*
			 * Read 16 words of plaintext data, not using arrays for cipher state
			 */
			long b0 = block_[0];
			long b1 = block_[1];
			long b2 = block_[2];
			long b3 = block_[3];
			long b4 = block_[4];
			long b5 = block_[5];
			long b6 = block_[6];
			long b7 = block_[7];
			long b8 = block_[8];
			long b9 = block_[9];
			long b10 = block_[10];
			long b11 = block_[11];
			long b12 = block_[12];
			long b13 = block_[13];
			long b14 = block_[14];
			long b15 = block_[15];
			/*
			 * First subkey injection.
			 */
			b0 += kw[0];
			b1 += kw[1];
			b2 += kw[2];
			b3 += kw[3];
			b4 += kw[4];
			b5 += kw[5];
			b6 += kw[6];
			b7 += kw[7];
			b8 += kw[8];
			b9 += kw[9];
			b10 += kw[10];
			b11 += kw[11];
			b12 += kw[12];
			b13 += kw[13] + t[0];
			b14 += kw[14] + t[1];
			b15 += kw[15];
			/*
			 * Rounds loop, unrolled to 8 rounds per iteration.
			 *
			 * Unrolling to multiples of 4 avoids the mod 4 check for key injection, and allows
			 * inlining of the permutations, which cycle every of 4 rounds (avoiding array
			 * index/lookup).
			 *
			 * Unrolling to multiples of 8 avoids the mod 8 rotation constant lookup, and allows
			 * inlining constant rotation values (avoiding array index/lookup).
			 */
			for (int d = 1; d < (ROUNDS_1024 / 4); d += 2) {
				int dm17 = mod17[d];
				int dm3 = mod3[d];
				/*
				 * 4 rounds of mix and permute.
				 *
				 * Permute schedule has a 4 round cycle, so permutes are inlined in the mix
				 * operations in each 4 round block.
				 */
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_0_0, b0 += b1);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_0_1, b2 += b3);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_0_2, b4 += b5);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_0_3, b6 += b7);
				b9 = ThreefishEngine.RotlXor(b9, ROTATION_0_4, b8 += b9);
				b11 = ThreefishEngine.RotlXor(b11, ROTATION_0_5, b10 += b11);
				b13 = ThreefishEngine.RotlXor(b13, ROTATION_0_6, b12 += b13);
				b15 = ThreefishEngine.RotlXor(b15, ROTATION_0_7, b14 += b15);
				b9 = ThreefishEngine.RotlXor(b9, ROTATION_1_0, b0 += b9);
				b13 = ThreefishEngine.RotlXor(b13, ROTATION_1_1, b2 += b13);
				b11 = ThreefishEngine.RotlXor(b11, ROTATION_1_2, b6 += b11);
				b15 = ThreefishEngine.RotlXor(b15, ROTATION_1_3, b4 += b15);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_1_4, b10 += b7);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_1_5, b12 += b3);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_1_6, b14 += b5);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_1_7, b8 += b1);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_2_0, b0 += b7);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_2_1, b2 += b5);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_2_2, b4 += b3);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_2_3, b6 += b1);
				b15 = ThreefishEngine.RotlXor(b15, ROTATION_2_4, b12 += b15);
				b13 = ThreefishEngine.RotlXor(b13, ROTATION_2_5, b14 += b13);
				b11 = ThreefishEngine.RotlXor(b11, ROTATION_2_6, b8 += b11);
				b9 = ThreefishEngine.RotlXor(b9, ROTATION_2_7, b10 += b9);
				b15 = ThreefishEngine.RotlXor(b15, ROTATION_3_0, b0 += b15);
				b11 = ThreefishEngine.RotlXor(b11, ROTATION_3_1, b2 += b11);
				b13 = ThreefishEngine.RotlXor(b13, ROTATION_3_2, b6 += b13);
				b9 = ThreefishEngine.RotlXor(b9, ROTATION_3_3, b4 += b9);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_3_4, b14 += b1);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_3_5, b8 += b5);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_3_6, b10 += b3);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_3_7, b12 += b7);
				/*
				 * Subkey injection for first 4 rounds.
				 */
				b0 += kw[dm17];
				b1 += kw[dm17 + 1];
				b2 += kw[dm17 + 2];
				b3 += kw[dm17 + 3];
				b4 += kw[dm17 + 4];
				b5 += kw[dm17 + 5];
				b6 += kw[dm17 + 6];
				b7 += kw[dm17 + 7];
				b8 += kw[dm17 + 8];
				b9 += kw[dm17 + 9];
				b10 += kw[dm17 + 10];
				b11 += kw[dm17 + 11];
				b12 += kw[dm17 + 12];
				b13 += kw[dm17 + 13] + t[dm3];
				b14 += kw[dm17 + 14] + t[dm3 + 1];
				b15 += kw[dm17 + 15] + d;
				/*
				 * 4 more rounds of mix/permute
				 */
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_4_0, b0 += b1);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_4_1, b2 += b3);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_4_2, b4 += b5);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_4_3, b6 += b7);
				b9 = ThreefishEngine.RotlXor(b9, ROTATION_4_4, b8 += b9);
				b11 = ThreefishEngine.RotlXor(b11, ROTATION_4_5, b10 += b11);
				b13 = ThreefishEngine.RotlXor(b13, ROTATION_4_6, b12 += b13);
				b15 = ThreefishEngine.RotlXor(b15, ROTATION_4_7, b14 += b15);
				b9 = ThreefishEngine.RotlXor(b9, ROTATION_5_0, b0 += b9);
				b13 = ThreefishEngine.RotlXor(b13, ROTATION_5_1, b2 += b13);
				b11 = ThreefishEngine.RotlXor(b11, ROTATION_5_2, b6 += b11);
				b15 = ThreefishEngine.RotlXor(b15, ROTATION_5_3, b4 += b15);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_5_4, b10 += b7);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_5_5, b12 += b3);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_5_6, b14 += b5);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_5_7, b8 += b1);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_6_0, b0 += b7);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_6_1, b2 += b5);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_6_2, b4 += b3);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_6_3, b6 += b1);
				b15 = ThreefishEngine.RotlXor(b15, ROTATION_6_4, b12 += b15);
				b13 = ThreefishEngine.RotlXor(b13, ROTATION_6_5, b14 += b13);
				b11 = ThreefishEngine.RotlXor(b11, ROTATION_6_6, b8 += b11);
				b9 = ThreefishEngine.RotlXor(b9, ROTATION_6_7, b10 += b9);
				b15 = ThreefishEngine.RotlXor(b15, ROTATION_7_0, b0 += b15);
				b11 = ThreefishEngine.RotlXor(b11, ROTATION_7_1, b2 += b11);
				b13 = ThreefishEngine.RotlXor(b13, ROTATION_7_2, b6 += b13);
				b9 = ThreefishEngine.RotlXor(b9, ROTATION_7_3, b4 += b9);
				b1 = ThreefishEngine.RotlXor(b1, ROTATION_7_4, b14 += b1);
				b5 = ThreefishEngine.RotlXor(b5, ROTATION_7_5, b8 += b5);
				b3 = ThreefishEngine.RotlXor(b3, ROTATION_7_6, b10 += b3);
				b7 = ThreefishEngine.RotlXor(b7, ROTATION_7_7, b12 += b7);
				/*
				 * Subkey injection for next 4 rounds.
				 */
				b0 += kw[dm17 + 1];
				b1 += kw[dm17 + 2];
				b2 += kw[dm17 + 3];
				b3 += kw[dm17 + 4];
				b4 += kw[dm17 + 5];
				b5 += kw[dm17 + 6];
				b6 += kw[dm17 + 7];
				b7 += kw[dm17 + 8];
				b8 += kw[dm17 + 9];
				b9 += kw[dm17 + 10];
				b10 += kw[dm17 + 11];
				b11 += kw[dm17 + 12];
				b12 += kw[dm17 + 13];
				b13 += kw[dm17 + 14] + t[dm3 + 1];
				b14 += kw[dm17 + 15] + t[dm3 + 2];
				b15 += kw[dm17 + 16] + d + 1;
			}
			/*
			 * Output cipher state.
			 */
			out_[0] = b0;
			out_[1] = b1;
			out_[2] = b2;
			out_[3] = b3;
			out_[4] = b4;
			out_[5] = b5;
			out_[6] = b6;
			out_[7] = b7;
			out_[8] = b8;
			out_[9] = b9;
			out_[10] = b10;
			out_[11] = b11;
			out_[12] = b12;
			out_[13] = b13;
			out_[14] = b14;
			out_[15] = b15;
		}

		public override void DecryptBlock(ulong[] block, ulong[] state) {
			long[] block_ = ((long[])(object)block);
			long[] state_ = ((long[])(object)state);
			long[] kw = this.kw;
			long[] t = this.t;
			int[] mod17 = MOD17;
			int[] mod3 = MOD3;
			/* Help the JIT avoid index bounds checks */
			if (kw.Length != 33) {
				throw new System.ArgumentException();
			}
			if (t.Length != 5) {
				throw new System.ArgumentException();
			}
			long b0 = block_[0];
			long b1 = block_[1];
			long b2 = block_[2];
			long b3 = block_[3];
			long b4 = block_[4];
			long b5 = block_[5];
			long b6 = block_[6];
			long b7 = block_[7];
			long b8 = block_[8];
			long b9 = block_[9];
			long b10 = block_[10];
			long b11 = block_[11];
			long b12 = block_[12];
			long b13 = block_[13];
			long b14 = block_[14];
			long b15 = block_[15];
			for (int d = (ROUNDS_1024 / 4) - 1; d >= 1; d -= 2) {
				int dm17 = mod17[d];
				int dm3 = mod3[d];
				/* Reverse key injection for second 4 rounds */
				b0 -= kw[dm17 + 1];
				b1 -= kw[dm17 + 2];
				b2 -= kw[dm17 + 3];
				b3 -= kw[dm17 + 4];
				b4 -= kw[dm17 + 5];
				b5 -= kw[dm17 + 6];
				b6 -= kw[dm17 + 7];
				b7 -= kw[dm17 + 8];
				b8 -= kw[dm17 + 9];
				b9 -= kw[dm17 + 10];
				b10 -= kw[dm17 + 11];
				b11 -= kw[dm17 + 12];
				b12 -= kw[dm17 + 13];
				b13 -= kw[dm17 + 14] + t[dm3 + 1];
				b14 -= kw[dm17 + 15] + t[dm3 + 2];
				b15 -= kw[dm17 + 16] + d + 1;
				/* Reverse second 4 mix/permute rounds */
				b15 = ThreefishEngine.XorRotr(b15, ROTATION_7_0, b0);
				b0 -= b15;
				b11 = ThreefishEngine.XorRotr(b11, ROTATION_7_1, b2);
				b2 -= b11;
				b13 = ThreefishEngine.XorRotr(b13, ROTATION_7_2, b6);
				b6 -= b13;
				b9 = ThreefishEngine.XorRotr(b9, ROTATION_7_3, b4);
				b4 -= b9;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_7_4, b14);
				b14 -= b1;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_7_5, b8);
				b8 -= b5;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_7_6, b10);
				b10 -= b3;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_7_7, b12);
				b12 -= b7;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_6_0, b0);
				b0 -= b7;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_6_1, b2);
				b2 -= b5;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_6_2, b4);
				b4 -= b3;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_6_3, b6);
				b6 -= b1;
				b15 = ThreefishEngine.XorRotr(b15, ROTATION_6_4, b12);
				b12 -= b15;
				b13 = ThreefishEngine.XorRotr(b13, ROTATION_6_5, b14);
				b14 -= b13;
				b11 = ThreefishEngine.XorRotr(b11, ROTATION_6_6, b8);
				b8 -= b11;
				b9 = ThreefishEngine.XorRotr(b9, ROTATION_6_7, b10);
				b10 -= b9;
				b9 = ThreefishEngine.XorRotr(b9, ROTATION_5_0, b0);
				b0 -= b9;
				b13 = ThreefishEngine.XorRotr(b13, ROTATION_5_1, b2);
				b2 -= b13;
				b11 = ThreefishEngine.XorRotr(b11, ROTATION_5_2, b6);
				b6 -= b11;
				b15 = ThreefishEngine.XorRotr(b15, ROTATION_5_3, b4);
				b4 -= b15;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_5_4, b10);
				b10 -= b7;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_5_5, b12);
				b12 -= b3;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_5_6, b14);
				b14 -= b5;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_5_7, b8);
				b8 -= b1;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_4_0, b0);
				b0 -= b1;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_4_1, b2);
				b2 -= b3;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_4_2, b4);
				b4 -= b5;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_4_3, b6);
				b6 -= b7;
				b9 = ThreefishEngine.XorRotr(b9, ROTATION_4_4, b8);
				b8 -= b9;
				b11 = ThreefishEngine.XorRotr(b11, ROTATION_4_5, b10);
				b10 -= b11;
				b13 = ThreefishEngine.XorRotr(b13, ROTATION_4_6, b12);
				b12 -= b13;
				b15 = ThreefishEngine.XorRotr(b15, ROTATION_4_7, b14);
				b14 -= b15;
				/* Reverse key injection for first 4 rounds */
				b0 -= kw[dm17];
				b1 -= kw[dm17 + 1];
				b2 -= kw[dm17 + 2];
				b3 -= kw[dm17 + 3];
				b4 -= kw[dm17 + 4];
				b5 -= kw[dm17 + 5];
				b6 -= kw[dm17 + 6];
				b7 -= kw[dm17 + 7];
				b8 -= kw[dm17 + 8];
				b9 -= kw[dm17 + 9];
				b10 -= kw[dm17 + 10];
				b11 -= kw[dm17 + 11];
				b12 -= kw[dm17 + 12];
				b13 -= kw[dm17 + 13] + t[dm3];
				b14 -= kw[dm17 + 14] + t[dm3 + 1];
				b15 -= kw[dm17 + 15] + d;
				/* Reverse first 4 mix/permute rounds */
				b15 = ThreefishEngine.XorRotr(b15, ROTATION_3_0, b0);
				b0 -= b15;
				b11 = ThreefishEngine.XorRotr(b11, ROTATION_3_1, b2);
				b2 -= b11;
				b13 = ThreefishEngine.XorRotr(b13, ROTATION_3_2, b6);
				b6 -= b13;
				b9 = ThreefishEngine.XorRotr(b9, ROTATION_3_3, b4);
				b4 -= b9;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_3_4, b14);
				b14 -= b1;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_3_5, b8);
				b8 -= b5;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_3_6, b10);
				b10 -= b3;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_3_7, b12);
				b12 -= b7;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_2_0, b0);
				b0 -= b7;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_2_1, b2);
				b2 -= b5;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_2_2, b4);
				b4 -= b3;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_2_3, b6);
				b6 -= b1;
				b15 = ThreefishEngine.XorRotr(b15, ROTATION_2_4, b12);
				b12 -= b15;
				b13 = ThreefishEngine.XorRotr(b13, ROTATION_2_5, b14);
				b14 -= b13;
				b11 = ThreefishEngine.XorRotr(b11, ROTATION_2_6, b8);
				b8 -= b11;
				b9 = ThreefishEngine.XorRotr(b9, ROTATION_2_7, b10);
				b10 -= b9;
				b9 = ThreefishEngine.XorRotr(b9, ROTATION_1_0, b0);
				b0 -= b9;
				b13 = ThreefishEngine.XorRotr(b13, ROTATION_1_1, b2);
				b2 -= b13;
				b11 = ThreefishEngine.XorRotr(b11, ROTATION_1_2, b6);
				b6 -= b11;
				b15 = ThreefishEngine.XorRotr(b15, ROTATION_1_3, b4);
				b4 -= b15;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_1_4, b10);
				b10 -= b7;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_1_5, b12);
				b12 -= b3;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_1_6, b14);
				b14 -= b5;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_1_7, b8);
				b8 -= b1;
				b1 = ThreefishEngine.XorRotr(b1, ROTATION_0_0, b0);
				b0 -= b1;
				b3 = ThreefishEngine.XorRotr(b3, ROTATION_0_1, b2);
				b2 -= b3;
				b5 = ThreefishEngine.XorRotr(b5, ROTATION_0_2, b4);
				b4 -= b5;
				b7 = ThreefishEngine.XorRotr(b7, ROTATION_0_3, b6);
				b6 -= b7;
				b9 = ThreefishEngine.XorRotr(b9, ROTATION_0_4, b8);
				b8 -= b9;
				b11 = ThreefishEngine.XorRotr(b11, ROTATION_0_5, b10);
				b10 -= b11;
				b13 = ThreefishEngine.XorRotr(b13, ROTATION_0_6, b12);
				b12 -= b13;
				b15 = ThreefishEngine.XorRotr(b15, ROTATION_0_7, b14);
				b14 -= b15;
			}
			/*
			 * First subkey uninjection.
			 */
			b0 -= kw[0];
			b1 -= kw[1];
			b2 -= kw[2];
			b3 -= kw[3];
			b4 -= kw[4];
			b5 -= kw[5];
			b6 -= kw[6];
			b7 -= kw[7];
			b8 -= kw[8];
			b9 -= kw[9];
			b10 -= kw[10];
			b11 -= kw[11];
			b12 -= kw[12];
			b13 -= kw[13] + t[0];
			b14 -= kw[14] + t[1];
			b15 -= kw[15];
			/*
			 * Output cipher state.
			 */
			state_[0] = b0;
			state_[1] = b1;
			state_[2] = b2;
			state_[3] = b3;
			state_[4] = b4;
			state_[5] = b5;
			state_[6] = b6;
			state_[7] = b7;
			state_[8] = b8;
			state_[9] = b9;
			state_[10] = b10;
			state_[11] = b11;
			state_[12] = b12;
			state_[13] = b13;
			state_[14] = b14;
			state_[15] = b15;
		}
	}

	static ThreefishEngine() {
		MOD9 = new int[MAX_ROUNDS];
		MOD17 = new int[MOD9.Length];
		MOD5 = new int[MOD9.Length];
		MOD3 = new int[MOD9.Length];
		{
			for (int i = 0; i < MOD9.Length; i++) {
				MOD17[i] = i % 17;
				MOD9[i] = i % 9;
				MOD5[i] = i % 5;
				MOD3[i] = i % 3;
			}
		}
	}
}
