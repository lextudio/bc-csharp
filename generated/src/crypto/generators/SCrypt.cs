namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Integers = Org.BouncyCastle.Utilities.Integers;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using PbeParametersGenerator = Org.BouncyCastle.Crypto.PbeParametersGenerator;
using Salsa20Engine = Org.BouncyCastle.Crypto.Engines.Salsa20Engine;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;

/// <summary>Implementation of the scrypt a password-based key derivation function.</summary>
/// <remarks>
/// Scrypt was created by Colin Percival and is specified in <see href="https://tools.ietf.org/html/rfc7914">RFC 7914 - The scrypt Password-Based Key Derivation Function</see>
/// </remarks>
public partial class SCrypt {
	private SCrypt() {
		// not used.
	}

	/// <summary>Generate a key using the scrypt key derivation function.</summary>
	/// <param name="P">the bytes of the pass phrase.</param>
	/// <param name="S">the salt to use for this invocation.</param>
	/// <param name="N">
	/// CPU/Memory cost parameter. Must be larger than 1, a power of 2 and less than
	///              <c>2^(128 * r / 8)</c>.
	/// </param>
	/// <param name="r">the block size, must be &gt;= 1.</param>
	/// <param name="p">
	/// Parallelization parameter. Must be a positive integer less than or equal to
	///              <c>Integer.MAX_VALUE / (128 * r * 8)</c>.
	/// </param>
	/// <param name="dkLen">the length of the key to generate.</param>
	/// <returns>the generated key.</returns>
	public static byte[] Generate(byte[] P, byte[] S, int N, int r, int p, int dkLen) {
		if (P == null) {
			throw new System.ArgumentException("Passphrase P must be provided.");
		}
		if (S == null) {
			throw new System.ArgumentException("Salt S must be provided.");
		}
		if (N <= 1 || !IsPowerOf2(N)) {
			throw new System.ArgumentException("Cost parameter N must be > 1 and a power of 2");
		}
		// Only value of r that cost (as an int) could be exceeded for is 1
		if (r == 1 && N >= 65536) {
			throw new System.ArgumentException("Cost parameter N must be > 1 and < 65536.");
		}
		if (r < 1) {
			throw new System.ArgumentException("Block size r must be >= 1.");
		}
		int maxParallel = Integer.MAX_VALUE / (128 * r * 8);
		if (p < 1 || p > maxParallel) {
			throw new System.ArgumentException("Parallelisation parameter p must be >= 1 and <= " + maxParallel + " (based on block size r of " + r + ")");
		}
		if (dkLen < 1) {
			throw new System.ArgumentException("Generated key length dkLen must be >= 1.");
		}
		return MFcrypt(P, S, N, r, p, dkLen);
	}

	private static byte[] MFcrypt(byte[] P, byte[] S, int N, int r, int p, int dkLen) {
		int MFLenBytes = r * 128;
		byte[] bytes = SingleIterationPBKDF2(P, S, p * MFLenBytes);
		int[] B = null;
		try {
			int BLen = bytes.Length >>> 2;
			B = new int[BLen];
			Pack.LittleEndianToInt(bytes, 0, B);
			/*
			 * Chunk memory allocations; We choose 'd' so that there will be 2**d chunks, each not
			 * larger than 32KiB, except that the minimum chunk size is 2 * r * 32.
			 */
			int d = 0;
			int total = N * r;
			while ((N - d) > 2 && total > (1 << 10)) {
				++d;
				total >>>= 1;
			}
			int MFLenWords = MFLenBytes >>> 2;
			for (int BOff = 0; BOff < BLen; BOff += MFLenWords) {
				// TODO These can be done in parallel threads
				SMix(B, BOff, N, d, r);
			}
			Pack.IntToLittleEndian(B, bytes, 0);
			return SingleIterationPBKDF2(P, bytes, dkLen);
		}
		finally {
			Clear(bytes);
			Clear(B);
		}
	}

	private static byte[] SingleIterationPBKDF2(byte[] P, byte[] S, int dkLen) {
		PbeParametersGenerator pGen = new Pkcs5S2ParametersGenerator(Sha256Digest.NewInstance());
		pGen.Init(P, S, 1);
		KeyParameter key = (KeyParameter)pGen.GenerateDerivedMacParameters(dkLen * 8);
		return key.Key;
	}

	private static void SMix(int[] B, int BOff, int N, int d, int r) {
		int powN = Integers.NumberOfTrailingZeros(N);
		int blocksPerChunk = N >>> d;
		int chunkCount = 1 << d;
		int chunkMask = blocksPerChunk - 1;
		int chunkPow = powN - d;
		int BCount = r * 32;
		int[] blockX1 = new int[16];
		int[] blockX2 = new int[16];
		int[] blockY = new int[BCount];
		int[] X = new int[BCount];
		int[][] VV = new int[chunkCount][];
		try {
			JavaSystem.Arraycopy(B, BOff, X, 0, BCount);
			for (int c = 0; c < chunkCount; ++c) {
				int[] V = new int[blocksPerChunk * BCount];
				VV[c] = V;
				int off = 0;
				for (int i = 0; i < blocksPerChunk; i += 2) {
					JavaSystem.Arraycopy(X, 0, V, off, BCount);
					off += BCount;
					BlockMix(X, blockX1, blockX2, blockY, r);
					JavaSystem.Arraycopy(blockY, 0, V, off, BCount);
					off += BCount;
					BlockMix(blockY, blockX1, blockX2, X, r);
				}
			}
			int mask = N - 1;
			for (int i = 0; i < N; ++i) {
				int j = X[BCount - 16] & mask;
				int[] V = VV[j >>> chunkPow];
				int VOff = (j & chunkMask) * BCount;
				JavaSystem.Arraycopy(V, VOff, blockY, 0, BCount);
				Xor(blockY, X, 0, blockY);
				BlockMix(blockY, blockX1, blockX2, X, r);
			}
			JavaSystem.Arraycopy(X, 0, B, BOff, BCount);
		}
		finally {
			ClearAll(VV);
			ClearAll(new int[][] { X, blockX1, blockX2, blockY });
		}
	}

	private static void BlockMix(int[] B, int[] X1, int[] X2, int[] Y, int r) {
		JavaSystem.Arraycopy(B, B.Length - 16, X1, 0, 16);
		int BOff = 0;
		int YOff = 0;
		int halfLen = B.Length >>> 1;
		for (int i = 2 * r; i > 0; --i) {
			Xor(X1, B, BOff, X2);
			Salsa20Engine.SalsaCore(8, X2, X1);
			JavaSystem.Arraycopy(X1, 0, Y, YOff, 16);
			YOff = halfLen + BOff - YOff;
			BOff += 16;
		}
	}

	private static void Xor(int[] a, int[] b, int bOff, int[] output) {
		for (int i = output.Length - 1; i >= 0; --i) {
			output[i] = a[i] ^ b[bOff + i];
		}
	}

	private static void Clear(byte[] array) {
		if (array != null) {
			Arrays.Fill(array, unchecked((byte)(0)));
		}
	}

	private static void Clear(int[] array) {
		if (array != null) {
			Arrays.Fill(array, 0);
		}
	}

	private static void ClearAll(int[][] arrays) {
		for (int i = 0; i < arrays.Length; ++i) {
			Clear(arrays[i]);
		}
	}

	// note: we know X is non-zero
	private static bool IsPowerOf2(int x) {
		return ((x & (x - 1)) == 0);
	}
}
