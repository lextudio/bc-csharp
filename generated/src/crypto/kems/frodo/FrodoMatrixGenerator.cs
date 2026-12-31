namespace Org.BouncyCastle.Crypto.Kems.Frodo;

using Org.BouncyCastle.Sharpen;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using IBlockCipher = Org.BouncyCastle.Crypto.IBlockCipher;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using Pack = Org.BouncyCastle.Crypto.Utilities.Pack;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>
/// Generation of the public matrix A for the standardised FrodoKEM parameter sets
/// (ISO/IEC 18033-2:2006/Amd 2:2026, Clause 14). Two variants are defined: the SHAKE128 variant
/// (Clause 14.5.8.3, OIDs <c>id-kem-frodokem*-shake</c>) and the AES-128 variant
/// (OIDs <c>id-kem-frodokem*-aes</c>, <c>1.0.18033.2.2.7.5</c>-<c>.8</c>).
/// </summary>
internal abstract partial class FrodoMatrixGenerator {
	internal readonly int n;

	internal readonly int q;

	internal FrodoMatrixGenerator(int n, int q) {
		this.n = n;
		this.q = q;
	}

	internal abstract short[] GenMatrix(byte[] seed, int seedOff, int seedLen);

	internal partial class Shake128MatrixGenerator : FrodoMatrixGenerator {
		internal Shake128MatrixGenerator(int n, int q) : base(n, q) {
		}

		internal override short[] GenMatrix(byte[] seed, int seedOff, int seedLen) {
			short[] A = new short[n * n];
			byte[] tmp = new byte[(16 * n) / 8];
			byte[] b = new byte[2 + seedLen];
			JavaSystem.Arraycopy(seed, seedOff, b, 2, seedLen);
			ShakeDigest digest = new ShakeDigest(128);
			for (int i = 0; i < n; i++) {
				// 1. b = i || seedA in {0,1}^{16 + len_seedA}, where i is encoded as 16-bit LE
				Pack.ShortToLittleEndian((short)i, b, 0);
				// 2. c_{i,0} || ... || c_{i,n-1} = SHAKE128(b, 16n), each c_{i,j} parsed as 16-bit LE
				digest.BlockUpdate(b, 0, b.Length);
				digest.OutputFinal(tmp, 0, tmp.Length);
				for (int j = 0; j < n; j++) {
					A[i * n + j] = (short)(Pack.LittleEndianToShort(tmp, 2 * j) & (q - 1));
				}
			}
			return A;
		}
	}

	internal partial class Aes128MatrixGenerator : FrodoMatrixGenerator {
		internal Aes128MatrixGenerator(int n, int q) : base(n, q) {
		}

		internal override short[] GenMatrix(byte[] seed, int seedOff, int seedLen) {
			// Generate matrix A using AES-128 (FrodoKEM specification, Algorithm 7).
			short[] A = new short[n * n];
			byte[] b = new byte[16];
			byte[] c = new byte[16];
			IBlockCipher cipher = AesEngine.NewInstance();
			cipher.Init(true, new KeyParameter(seed, seedOff, seedLen));
			for (int i = 0; i < n; i++) {
				Pack.ShortToLittleEndian((short)i, b, 0);
				for (int j = 0; j < n; j += 8) {
					// 3. b = i || j || 0 ... 0 in {0,1}^128, where i and j are encoded as 16-bit LE
					Pack.ShortToLittleEndian((short)j, b, 2);
					// 4. c = AES128(seedA, b)
					cipher.ProcessBlock(b, 0, c, 0);
					for (int k = 0; k < 8; k++) {
						// 6. A[i][j+k] = c[k] where c is treated as a sequence of 8 16-bit LE
						A[i * n + j + k] = (short)(Pack.LittleEndianToShort(c, 2 * k) & (q - 1));
					}
				}
			}
			return A;
		}
	}
}
