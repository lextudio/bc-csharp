namespace Org.BouncyCastle.Crypto.Macs;

using Org.BouncyCastle.Sharpen;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using IMac = Org.BouncyCastle.Crypto.IMac;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using OutputLengthException = Org.BouncyCastle.Crypto.OutputLengthException;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using Poly1305KeyGenerator = Org.BouncyCastle.Crypto.Generators.Poly1305KeyGenerator;

/// <summary>Poly1305 message authentication code, designed by D. J. Bernstein.</summary>
/// <seealso cref="Poly1305KeyGenerator"/>
/// <remarks>
/// <para>
/// Poly1305 computes a 128-bit (16 bytes) authenticator, using a 128 bit nonce and a 256 bit key
/// consisting of a 128 bit key applied to an underlying cipher, and a 128 bit key (with 106
/// effective key bits) used in the authenticator.
/// </para><para>
/// The polynomial calculation in this implementation is adapted from the public domain <see href="https://github.com/floodyberry/poly1305-donna">poly1305-donna-unrolled</see> C implementation
/// by Andrew M (@floodyberry).</para>
/// </remarks>
public partial class Poly1305 : IMac {
	private const int BLOCK_SIZE = 16;

	private readonly IBlockCipher cipher;

	private readonly byte[] singleByte = new byte[1];

	// Initialised state
	/// <summary>Polynomial key</summary>
	private int r0;

	private int r1;

	private int r2;

	private int r3;

	private int r4;

	/// <summary>Precomputed 5 * r[1..4]</summary>
	private int s1;

	private int s2;

	private int s3;

	private int s4;

	/// <summary>Encrypted nonce</summary>
	private int k0;

	private int k1;

	private int k2;

	private int k3;

	// Accumulating state
	/// <summary>Current block of buffered input</summary>
	private readonly byte[] currentBlock = new byte[BLOCK_SIZE];

	/// <summary>Current offset in input buffer</summary>
	private int currentBlockOffset = 0;

	/// <summary>Polynomial accumulator</summary>
	private int h0;

	private int h1;

	private int h2;

	private int h3;

	private int h4;

	/// <summary>Constructs a Poly1305 MAC, where the key passed to init() will be used directly.</summary>
	public Poly1305() {
		this.cipher = null;
	}

	/// <summary>Constructs a Poly1305 MAC, using a 128 bit block cipher.</summary>
	public Poly1305(IBlockCipher cipher) {
		if (cipher.GetBlockSize() != BLOCK_SIZE) {
			throw new System.ArgumentException("Poly1305 requires a 128 bit block cipher.");
		}
		this.cipher = cipher;
	}

	/// <summary>Initialises the Poly1305 MAC.</summary>
	/// <param name="params">
	/// if used with a block cipher, then a <see cref="ParametersWithIV"/> containing a 128 bit
	///        nonce and a <see cref="KeyParameter"/> with a 256 bit key complying to the
	///        <see cref="Poly1305KeyGenerator">Poly1305 key format</see>, otherwise just the
	///        <see cref="KeyParameter"/>.
	/// </param>
	public virtual void Init(ICipherParameters @params) {
		byte[] nonce = null;
		if (cipher != null) {
			if (!(@params is ParametersWithIV)) {
				throw new System.ArgumentException("Poly1305 requires an IV when used with a block cipher.");
			}
			ParametersWithIV ivParams = (ParametersWithIV)@params;
			nonce = ivParams.IV;
			@params = ivParams.Parameters;
		}
		if (!(@params is KeyParameter)) {
			throw new System.ArgumentException("Poly1305 requires a key.");
		}
		KeyParameter keyParams = (KeyParameter)@params;
		SetKey(keyParams.Key, nonce);
		Reset();
	}

	private void SetKey(byte[] key, byte[] nonce) {
		if (key.Length != 32) {
			throw new System.ArgumentException("Poly1305 key must be 256 bits.");
		}
		if (cipher != null && (nonce == null || nonce.Length != BLOCK_SIZE)) {
			throw new System.ArgumentException("Poly1305 requires a 128 bit IV.");
		}
		// Extract r portion of key (and "clamp" the values)
		int t0 = Pack.LittleEndianToInt(key, 0);
		int t1 = Pack.LittleEndianToInt(key, 4);
		int t2 = Pack.LittleEndianToInt(key, 8);
		int t3 = Pack.LittleEndianToInt(key, 12);
		// NOTE: The masks perform the key "clamping" implicitly
		r0 = t0 & 0x03FFFFFF;
		r1 = ((t0 >>> 26) | (t1 << 6)) & 0x03FFFF03;
		r2 = ((t1 >>> 20) | (t2 << 12)) & 0x03FFC0FF;
		r3 = ((t2 >>> 14) | (t3 << 18)) & 0x03F03FFF;
		r4 = (t3 >>> 8) & 0x000FFFFF;
		// Precompute multipliers
		s1 = r1 * 5;
		s2 = r2 * 5;
		s3 = r3 * 5;
		s4 = r4 * 5;
		byte[] kBytes;
		int kOff;
		if (cipher == null) {
			kBytes = key;
			kOff = BLOCK_SIZE;
		}
		else {
			// Compute encrypted nonce
			kBytes = new byte[BLOCK_SIZE];
			kOff = 0;
			cipher.Init(true, new KeyParameter(key, BLOCK_SIZE, BLOCK_SIZE));
			cipher.ProcessBlock(nonce, 0, kBytes, 0);
		}
		k0 = Pack.LittleEndianToInt(kBytes, kOff + 0);
		k1 = Pack.LittleEndianToInt(kBytes, kOff + 4);
		k2 = Pack.LittleEndianToInt(kBytes, kOff + 8);
		k3 = Pack.LittleEndianToInt(kBytes, kOff + 12);
	}

	public virtual string AlgorithmName {
		get {
			return cipher == null ? "Poly1305" : "Poly1305-" + cipher.AlgorithmName;
		}
	}

	public virtual int GetMacSize() {
		return BLOCK_SIZE;
	}

	public virtual void Update(byte @in) {
		singleByte[0] = @in;
		BlockUpdate(singleByte, 0, 1);
	}

	public virtual void BlockUpdate(byte[] @in, int inOff, int len) {
		int copied = 0;
		while (len > copied) {
			if (currentBlockOffset == BLOCK_SIZE) {
				ProcessBlock();
				currentBlockOffset = 0;
			}
			/*
			 * From a block boundary, absorb whole blocks straight from the input - all but the last block, which
			 * goes to the buffer as before, so the state ends up exactly as if each block had been buffered.
			 */
			if (currentBlockOffset == 0 && len - copied > BLOCK_SIZE) {
				int blocks = (len - copied - 1) / BLOCK_SIZE;
				ProcessBlocks(@in, inOff + copied, blocks, 1 << 24);
				copied += blocks * BLOCK_SIZE;
			}
			int toCopy = JavaMath.Min((len - copied), BLOCK_SIZE - currentBlockOffset);
			JavaSystem.Arraycopy(@in, copied + inOff, currentBlock, currentBlockOffset, toCopy);
			copied += toCopy;
			currentBlockOffset += toCopy;
		}
	}

	private void ProcessBlock() {
		if (currentBlockOffset < BLOCK_SIZE) {
			currentBlock[currentBlockOffset] = 1;
			for (int i = currentBlockOffset + 1; i < BLOCK_SIZE; i++) {
				currentBlock[i] = 0;
			}
		}
		ProcessBlocks(currentBlock, 0, 1, currentBlockOffset == BLOCK_SIZE ? 1 << 24 : 0);
	}

	/// <summary>
	/// Absorb whole 16-byte blocks into the accumulator, the accumulator and key in local variables throughout.
	/// </summary>
	/// <param name="in">the blocks</param>
	/// <param name="inOff">the offset of the first block</param>
	/// <param name="blocks">the number of blocks</param>
	/// <param name="hibit">1 &lt;&lt; 24, the 2^128 bit in limb 4, for full message blocks; 0 for the padded final block</param>
	private void ProcessBlocks(byte[] @in, int inOff, int blocks, int hibit) {
		int r0 = this.r0;
		int r1 = this.r1;
		int r2 = this.r2;
		int r3 = this.r3;
		int r4 = this.r4;
		int s1 = this.s1;
		int s2 = this.s2;
		int s3 = this.s3;
		int s4 = this.s4;
		int h0 = this.h0;
		int h1 = this.h1;
		int h2 = this.h2;
		int h3 = this.h3;
		int h4 = this.h4;
		for (int block = 0; block < blocks; ++block, inOff += BLOCK_SIZE) {
			long t0 = 0xffffffffL & Pack.LittleEndianToInt(@in, inOff);
			long t1 = 0xffffffffL & Pack.LittleEndianToInt(@in, inOff + 4);
			long t2 = 0xffffffffL & Pack.LittleEndianToInt(@in, inOff + 8);
			long t3 = 0xffffffffL & Pack.LittleEndianToInt(@in, inOff + 12);
			h0 = unchecked((int)(h0 + (t0 & 0x3ffffff)));
			h1 = unchecked((int)(h1 + ((((t1 << 32) | t0) >>> 26) & 0x3ffffff)));
			h2 = unchecked((int)(h2 + ((((t2 << 32) | t1) >>> 20) & 0x3ffffff)));
			h3 = unchecked((int)(h3 + ((((t3 << 32) | t2) >>> 14) & 0x3ffffff)));
			h4 = unchecked((int)(h4 + ((t3 >>> 8) + hibit)));
			long tp0 = Mul32x32_64(h0, r0) + Mul32x32_64(h1, s4) + Mul32x32_64(h2, s3) + Mul32x32_64(h3, s2) + Mul32x32_64(h4, s1);
			long tp1 = Mul32x32_64(h0, r1) + Mul32x32_64(h1, r0) + Mul32x32_64(h2, s4) + Mul32x32_64(h3, s3) + Mul32x32_64(h4, s2);
			long tp2 = Mul32x32_64(h0, r2) + Mul32x32_64(h1, r1) + Mul32x32_64(h2, r0) + Mul32x32_64(h3, s4) + Mul32x32_64(h4, s3);
			long tp3 = Mul32x32_64(h0, r3) + Mul32x32_64(h1, r2) + Mul32x32_64(h2, r1) + Mul32x32_64(h3, r0) + Mul32x32_64(h4, s4);
			long tp4 = Mul32x32_64(h0, r4) + Mul32x32_64(h1, r3) + Mul32x32_64(h2, r2) + Mul32x32_64(h3, r1) + Mul32x32_64(h4, r0);
			h0 = (int)tp0 & 0x3ffffff;
			tp1 += (tp0 >>> 26);
			h1 = (int)tp1 & 0x3ffffff;
			tp2 += (tp1 >>> 26);
			h2 = (int)tp2 & 0x3ffffff;
			tp3 += (tp2 >>> 26);
			h3 = (int)tp3 & 0x3ffffff;
			tp4 += (tp3 >>> 26);
			h4 = (int)tp4 & 0x3ffffff;
			h0 += (int)(tp4 >>> 26) * 5;
			h1 += (h0 >>> 26);
			h0 &= 0x3ffffff;
		}
		this.h0 = h0;
		this.h1 = h1;
		this.h2 = h2;
		this.h3 = h3;
		this.h4 = h4;
	}

	public virtual int DoFinal(byte[] @out, int outOff) {
		if (outOff + BLOCK_SIZE > @out.Length) {
			throw new OutputLengthException("Output buffer is too short.");
		}
		if (currentBlockOffset > 0) {
			// Process padded final block
			ProcessBlock();
		}
		h1 += (h0 >>> 26);
		h0 &= 0x3ffffff;
		h2 += (h1 >>> 26);
		h1 &= 0x3ffffff;
		h3 += (h2 >>> 26);
		h2 &= 0x3ffffff;
		h4 += (h3 >>> 26);
		h3 &= 0x3ffffff;
		h0 += (h4 >>> 26) * 5;
		h4 &= 0x3ffffff;
		h1 += (h0 >>> 26);
		h0 &= 0x3ffffff;
		int g0;
		int g1;
		int g2;
		int g3;
		int g4;
		int b;
		g0 = h0 + 5;
		b = g0 >>> 26;
		g0 &= 0x3ffffff;
		g1 = h1 + b;
		b = g1 >>> 26;
		g1 &= 0x3ffffff;
		g2 = h2 + b;
		b = g2 >>> 26;
		g2 &= 0x3ffffff;
		g3 = h3 + b;
		b = g3 >>> 26;
		g3 &= 0x3ffffff;
		g4 = h4 + b - (1 << 26);
		b = (g4 >>> 31) - 1;
		int nb = ~b;
		h0 = (h0 & nb) | (g0 & b);
		h1 = (h1 & nb) | (g1 & b);
		h2 = (h2 & nb) | (g2 & b);
		h3 = (h3 & nb) | (g3 & b);
		h4 = (h4 & nb) | (g4 & b);
		long f0;
		long f1;
		long f2;
		long f3;
		f0 = (((h0) | (h1 << 26)) & 0xffffffffL) + (0xffffffffL & k0);
		f1 = (((h1 >>> 6) | (h2 << 20)) & 0xffffffffL) + (0xffffffffL & k1);
		f2 = (((h2 >>> 12) | (h3 << 14)) & 0xffffffffL) + (0xffffffffL & k2);
		f3 = (((h3 >>> 18) | (h4 << 8)) & 0xffffffffL) + (0xffffffffL & k3);
		Pack.IntToLittleEndian((int)f0, @out, outOff);
		f1 += (f0 >>> 32);
		Pack.IntToLittleEndian((int)f1, @out, outOff + 4);
		f2 += (f1 >>> 32);
		Pack.IntToLittleEndian((int)f2, @out, outOff + 8);
		f3 += (f2 >>> 32);
		Pack.IntToLittleEndian((int)f3, @out, outOff + 12);
		Reset();
		return BLOCK_SIZE;
	}

	public virtual void Reset() {
		currentBlockOffset = 0;
		h0 = h1 = h2 = h3 = h4 = 0;
	}

	private static long Mul32x32_64(int i1, int i2) {
		return (i1 & 0xFFFFFFFFL) * i2;
	}
}
