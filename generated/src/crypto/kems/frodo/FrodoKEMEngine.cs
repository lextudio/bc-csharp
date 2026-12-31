namespace Org.BouncyCastle.Crypto.Kems.Frodo;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Bytes = Org.BouncyCastle.Utilities.Bytes;
using FrodoKemParameters = Org.BouncyCastle.Crypto.Parameters.FrodoKemParameters;
using IXof = Org.BouncyCastle.Crypto.IXof;
using Nat = Org.BouncyCastle.Math.Raw.Nat;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>
/// FrodoKEM as standardised in ISO/IEC 18033-2:2006/Amd 2:2026, Clause 14, for the SHAKE parameter
/// sets at security levels 976 and 1344. A single engine implements both the salted "FrodoKEM"
/// (Salted Fujisaki-Okamoto transform) and the ephemeral "eFrodoKEM" (no salt) variants, selected by
/// the <c>salted</c> flag: when salted, the seed seedSE is enlarged to 2*len_mu bits and a salt of
/// 2*len_mu bits is folded into the G_2 hash and the shared secret and carried in the ciphertext;
/// when not salted, len_salt is zero and every salt operation below is a no-op.
/// </summary>
public partial class FrodoKemEngine {
	// constant parameters
	public const int nbar = 8;

	private const int mbar = 8;

	private const int len_seedA = 128;

	private const int len_z = 128;

	private const int len_chi = 16;

	private const int len_seedA_bytes = len_seedA / 8;

	private const int len_z_bytes = len_z / 8;

	private const int len_chi_bytes = len_chi / 8;

	// CDF tables for the noise distribution (ISO/IEC 18033-2 Table 14.9-4)
	private static readonly short[] cdf_table976 = new short[] { 5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767 };

	private static readonly short[] cdf_table1344 = new short[] { 9142, 23462, 30338, 32361, 32725, 32765, 32767 };

	// parameters for Frodo{n}
	private readonly int D;

	private readonly int q;

	private readonly int n;

	private readonly int B;

	private readonly int len_sk_bytes;

	private readonly int len_pk_bytes;

	private readonly int len_ct_bytes;

	private readonly short[] T_chi;

	private readonly int len_mu_bytes;

	private readonly int len_seedSE_bytes;

	private readonly int len_s_bytes;

	private readonly int len_k_bytes;

	private readonly int len_pkh_bytes;

	private readonly int len_ss_bytes;

	private readonly int len_salt_bytes;

	//
	private readonly FrodoMatrixGenerator gen;

	public static FrodoKemEngine GetInstance(FrodoKemParameters @params) {
		return new FrodoKemEngine(@params.IsAes, @params.GetN(), @params.GetD(), @params.GetB(), @params.IsSalted);
	}

	public virtual int CipherTextSize {
		get {
			return len_ct_bytes;
		}
	}

	public virtual int SessionKeySize {
		get {
			return len_ss_bytes;
		}
	}

	public virtual int PrivateKeySize {
		get {
			return len_sk_bytes;
		}
	}

	public virtual int PublicKeySize {
		get {
			return len_pk_bytes;
		}
	}

	internal FrodoKemEngine(bool useAes, int n, int D, int B, bool salted) {
		this.n = n;
		this.D = D;
		this.q = (1 << D);
		this.B = B;
		// all same size
		int len_mu = (B * nbar * nbar);
		// Salted FrodoKEM enlarges seedSE to 2*len_mu bits and uses a salt of 2*len_mu bits;
		// ephemeral eFrodoKEM uses seedSE = len_mu bits and no salt (len_salt = 0).
		int len_seedSE = salted ? 2 * len_mu : len_mu;
		this.len_mu_bytes = len_mu / 8;
		this.len_seedSE_bytes = len_seedSE / 8;
		this.len_s_bytes = len_mu / 8;
		this.len_k_bytes = len_mu / 8;
		this.len_pkh_bytes = len_mu / 8;
		this.len_ss_bytes = len_mu / 8;
		this.len_salt_bytes = salted ? 2 * len_mu_bytes : 0;
		this.len_ct_bytes = (D * n * nbar) / 8 + (D * nbar * nbar) / 8 + len_salt_bytes;
		this.len_pk_bytes = len_seedA_bytes + (D * n * nbar) / 8;
		this.len_sk_bytes = len_s_bytes + len_pk_bytes + (2 * n * nbar + len_pkh_bytes);
		this.T_chi = (n == 976) ? cdf_table976 : cdf_table1344;
		this.gen = useAes ? (FrodoMatrixGenerator)(new FrodoMatrixGenerator.Aes128MatrixGenerator(n, q)) : new FrodoMatrixGenerator.Shake128MatrixGenerator(n, q);
	}

	private short[] Sample_matrix(short[] r, int offset, int n1, int n2) {
		short[] E = new short[n1 * n2];
		Sample(T_chi, r, offset, E);
		return E;
	}

	private short[] Matrix_transpose(short[] X, int n2) {
		short[] res = new short[nbar * n2];
		for (int i = 0; i < n2; i++) {
			for (int j = 0; j < nbar; j++) {
				res[i * nbar + j] = X[j * n2 + i];
			}
		}
		return res;
	}

	private short[] Matrix_mul(short[] X, int Xrow, int Xcol, short[] Y, int Ycol) {
		int qMask = q - 1;
		short[] res = new short[Xrow * Ycol];
		// ikj ordering with an int row accumulator: the inner loop walks Y[] and acc[] contiguously
		// in j against a loop-invariant X[i][k], which C2 SuperWord can auto-vectorize. Each acc[j]
		// still sums over k in increasing order, exactly as the ijk schoolbook form did, so the int
		// accumulation - and hence the final (short)(acc & qMask), even where the products overflow
		// int and wrap mod 2^32 for q = 2^16 - is bit-for-bit identical to the original.
		int[] acc = new int[Ycol];
		for (int i = 0; i < Xrow; i++) {
			Arrays.Fill(acc, 0);
			int xRow = i * Xcol;
			for (int k = 0; k < Xcol; k++) {
				int xik = X[xRow + k];
				int yRow = k * Ycol;
				for (int j = 0; j < Ycol; j++) {
					acc[j] += xik * Y[yRow + j];
				}
			}
			int resRow = i * Ycol;
			for (int j = 0; j < Ycol; j++) {
				res[resRow + j] = (short)(acc[j] & qMask);
			}
		}
		return res;
	}

	private short[] Matrix_add(short[] X, short[] Y, int n1, int m1) {
		int qMask = q - 1;
		short[] res = new short[n1 * m1];
		for (int i = 0; i < n1; i++) {
			for (int j = 0; j < m1; j++) {
				res[i * m1 + j] = (short)((X[i * m1 + j] + Y[i * m1 + j]) & qMask);
			}
		}
		return res;
	}

	// Packs a short array into a byte array using only the D amount of least significant bits
	private byte[] Pack(short[] C) {
		int n = C.Length;
		byte[] @out = new byte[D * n / 8];
		short i = 0;
		// whole bytes already filled in
		short j = 0;
		// whole uint16_t already copied
		short w = 0;
		// the leftover, not yet copied
		byte bits = 0;
		// the number of lsb in w
		while (i < @out.Length && (j < n || ((j == n) && ((sbyte)bits > 0)))) {
			byte b = 0;
			// bits in out[i] already filled in
			while ((sbyte)b < 8) {
				int nbits = JavaMath.Min(8 - (sbyte)b, (sbyte)bits);
				short mask = (short)((1 << nbits) - 1);
				byte t = (byte)((w >> ((sbyte)bits - nbits)) & mask);
				// the bits to copy from w to out
				@out[i] = (byte)((sbyte)@out[i] + ((sbyte)t << (8 - (sbyte)b - nbits)));
				b = unchecked((byte)((sbyte)b + (nbits)));
				bits = unchecked((byte)((sbyte)bits - (nbits)));
				if (bits == 0) {
					if (j >= n) {
						break;
						// the input vector is exhausted
					}
					w = C[j];
					bits = (byte)D;
					j++;
				}
			}
			if (b == 8) {
				// out[i] is filled in
				i++;
			}
		}
		return @out;
	}

	public virtual void Kem_keypair(byte[] pk, byte[] sk, SecureRandom random) {
		// a SHAKE instance is mutable state, so it is built per call rather than shared -
		// an engine may be reached concurrently through a cached extractor or generator
		IXof digest = new ShakeDigest(256);
		// 1. Choose uniformly random seeds s || seedSE || z
		byte[] s_seedSE_z = new byte[len_s_bytes + len_seedSE_bytes + len_z_bytes];
		random.NextBytes(s_seedSE_z);
		byte[] s = Arrays.CopyOfRange(s_seedSE_z, 0, len_s_bytes);
		byte[] seedSE = Arrays.CopyOfRange(s_seedSE_z, len_s_bytes, len_s_bytes + len_seedSE_bytes);
		byte[] z = Arrays.CopyOfRange(s_seedSE_z, len_s_bytes + len_seedSE_bytes, len_s_bytes + len_seedSE_bytes + len_z_bytes);
		// 2. Generate pseudo-random seed seedA = SHAKE(z, len_seedA) (length in bits)
		byte[] seedA = new byte[len_seedA_bytes];
		digest.BlockUpdate(z, 0, z.Length);
		digest.OutputFinal(seedA, 0, seedA.Length);
		// 3. A = Frodo.Gen(seedA)
		short[] A = gen.GenMatrix(seedA, 0, seedA.Length);
		// 4. r = SHAKE(0x5F || seedSE, 2*n*nbar*len_chi) (length in bits)
		byte[] rbytes = new byte[2 * n * nbar * len_chi_bytes];
		digest.Update(unchecked((byte)(0x5f)));
		digest.BlockUpdate(seedSE, 0, seedSE.Length);
		digest.OutputFinal(rbytes, 0, rbytes.Length);
		short[] r = global::Org.BouncyCastle.Crypto.Utilities.Pack.LittleEndianToShort(rbytes, 0, rbytes.Length / 2);
		// 5. S^T = Frodo.SampleMatrix(r[0 .. n*nbar-1], nbar, n)
		short[] S_T = Sample_matrix(r, 0, nbar, n);
		short[] S = Matrix_transpose(S_T, n);
		// 6. E = Frodo.SampleMatrix(r[n*nbar .. 2*n*nbar-1], n, nbar)
		short[] E = Sample_matrix(r, n * nbar, n, nbar);
		// 7. B = A * S + E
		short[] B = Matrix_add(Matrix_mul(A, n, n, S, nbar), E, n, nbar);
		// 8. b = Pack(B)
		byte[] b = Pack(B);
		// 9. pkh = SHAKE(seedA || b, len_pkh) (length in bits)
		// 10. pk = seedA || b
		JavaSystem.Arraycopy(seedA, 0, pk, 0, len_seedA_bytes);
		JavaSystem.Arraycopy(b, 0, pk, len_seedA_bytes, len_pk_bytes - len_seedA_bytes);
		byte[] pkh = new byte[len_pkh_bytes];
		digest.BlockUpdate(pk, 0, pk.Length);
		digest.OutputFinal(pkh, 0, pkh.Length);
		//10. sk = (s || seedA || b, S^T, pkh)
		JavaSystem.Arraycopy(s, 0, sk, 0, len_s_bytes);
		JavaSystem.Arraycopy(pk, 0, sk, len_s_bytes, len_pk_bytes);
		global::Org.BouncyCastle.Crypto.Utilities.Pack.ShortToLittleEndian(S_T, sk, len_s_bytes + len_pk_bytes);
		JavaSystem.Arraycopy(pkh, 0, sk, len_sk_bytes - len_pkh_bytes, len_pkh_bytes);
	}

	private short[] Unpack(byte[] @in, int n1, int n2) {
		short[] @out = new short[n1 * n2];
		short i = 0;
		// whole uint16_t already filled in
		short j = 0;
		// whole bytes already copied
		byte w = 0;
		// the leftover, not yet copied
		byte bits = 0;
		// the number of lsb bits of w
		while (i < @out.Length && (j < @in.Length || ((j == @in.Length) && ((sbyte)bits > 0)))) {
			byte b = 0;
			// bits in out[i] already filled in
			while ((sbyte)b < D) {
				int nbits = JavaMath.Min(D - (sbyte)b, (sbyte)bits);
				short mask = (short)(((1 << nbits) - 1) & 0xffff);
				byte t = (byte)((((w & 0xff) >>> ((bits & 0xff) - nbits)) & (mask & 0xffff)) & 0xff);
				// the bits to copy from w to out
				@out[i] = (short)((@out[i] & 0xffff) + (((t & 0xff) << (D - (b & 0xff) - nbits))) & 0xffff);
				b = unchecked((byte)((sbyte)b + (nbits)));
				bits = unchecked((byte)((sbyte)bits - (nbits)));
				w = unchecked((byte)(w & (~(mask << (sbyte)bits))));
				if (bits == 0) {
					if (j >= @in.Length) {
						break;
						// the input vector is exhausted
					}
					w = @in[j];
					bits = 8;
					j++;
				}
			}
			if ((sbyte)b == D) {
				// out[i] is filled in
				i++;
			}
		}
		return @out;
	}

	private short[] Encode(byte[] k) {
		int byte_index = 0;
		int bit = 0;
		short[] K = new short[mbar * nbar];
		// 1. for i = 0; i < mbar; i += 1
		for (int i = 0; i < mbar; i++) {
			// 2. for j = 0; j < nbar; j += 1
			for (int j = 0; j < nbar; j++) {
				// 3. tmp = sum_{l=0}^{B-1} k_{(i*nbar+j)*B+l} 2^l
				int temp = 0;
				for (int l = 0; l < B; l++) {
					temp += (((sbyte)k[byte_index] >>> bit) & 1) << l;
					++bit;
					byte_index += bit >>> 3;
					bit &= 7;
				}
				// 4. K[i][j] = ec(tmp) = tmp * q/2^B
				K[i * nbar + j] = (short)(temp * (q / (1 << B)));
			}
		}
		return K;
	}

	public virtual void Kem_enc(byte[] ct, byte[] ss, byte[] pk, SecureRandom random) {
		// a SHAKE instance is mutable state, so it is built per call rather than shared -
		// an engine may be reached concurrently through a cached extractor or generator
		IXof digest = new ShakeDigest(256);
		// Parse pk = seedA || b
		byte[] b = Arrays.CopyOfRange(pk, len_seedA_bytes, len_pk_bytes);
		// 1. Choose a uniformly random key mu in {0,1}^len_mu and, for the salted variant, a salt
		//    in {0,1}^len_salt. They are drawn together as mu || salt in a single request so the KAT
		//    DRBG consumption matches the standard; for eFrodoKEM len_salt_bytes == 0, so this draws
		//    exactly mu.
		byte[] mu_salt = new byte[len_mu_bytes + len_salt_bytes];
		random.NextBytes(mu_salt);
		byte[] mu = Arrays.CopyOfRange(mu_salt, 0, len_mu_bytes);
		byte[] salt = Arrays.CopyOfRange(mu_salt, len_mu_bytes, len_mu_bytes + len_salt_bytes);
		// 2. pkh = SHAKE(pk, len_pkh)
		byte[] pkh = new byte[len_pkh_bytes];
		digest.BlockUpdate(pk, 0, len_pk_bytes);
		digest.OutputFinal(pkh, 0, len_pkh_bytes);
		// 3. seedSE || k = SHAKE(pkh || mu || salt, len_seedSE + len_k) (length in bits)
		//    (salt is empty for eFrodoKEM, reducing this to SHAKE(pkh || mu))
		byte[] seedSE_k = new byte[len_seedSE_bytes + len_k_bytes];
		digest.BlockUpdate(pkh, 0, len_pkh_bytes);
		digest.BlockUpdate(mu, 0, len_mu_bytes);
		digest.BlockUpdate(salt, 0, len_salt_bytes);
		digest.OutputFinal(seedSE_k, 0, len_seedSE_bytes + len_k_bytes);
		byte[] seedSE = Arrays.CopyOfRange(seedSE_k, 0, len_seedSE_bytes);
		byte[] k = Arrays.CopyOfRange(seedSE_k, len_seedSE_bytes, len_seedSE_bytes + len_k_bytes);
		// 4. r = SHAKE(0x96 || seedSE, 2*mbar*n + mbar*nbar*len_chi) (length in bits)
		byte[] rbytes = new byte[(2 * mbar * n + mbar * nbar) * len_chi_bytes];
		digest.Update(unchecked((byte)(0x96)));
		digest.BlockUpdate(seedSE, 0, seedSE.Length);
		digest.OutputFinal(rbytes, 0, rbytes.Length);
		short[] r = global::Org.BouncyCastle.Crypto.Utilities.Pack.LittleEndianToShort(rbytes, 0, rbytes.Length / 2);
		// 5. S' = Frodo.SampleMatrix(r[0 .. mbar*n-1], mbar, n)
		short[] Sprime = Sample_matrix(r, 0, mbar, n);
		// 6. E' = Frodo.SampleMatrix(r[mbar*n .. 2*mbar*n-1], mbar, n)
		short[] Eprime = Sample_matrix(r, mbar * n, mbar, n);
		// 7. A = Frodo.Gen(seedA)
		short[] A = gen.GenMatrix(pk, 0, len_seedA_bytes);
		// 8. B' = S' A + E'
		short[] Bprime = Matrix_add(Matrix_mul(Sprime, mbar, n, A, n), Eprime, mbar, n);
		// 9. c1 = Frodo.Pack(B')
		byte[] c1 = Pack(Bprime);
		// 10. E'' = Frodo.SampleMatrix(r[2*mbar*n .. 2*mbar*n + mbar*nbar-1], mbar, n)
		short[] Eprimeprime = Sample_matrix(r, 2 * mbar * n, mbar, nbar);
		// 11. B = Frodo.Unpack(b, n, nbar)
		short[] B = Unpack(b, n, nbar);
		// 12. V = S' B + E''
		short[] V = Matrix_add(Matrix_mul(Sprime, mbar, n, B, nbar), Eprimeprime, mbar, nbar);
		// 13. C = V + Frodo.Encode(mu)
		short[] EncodedMU = Encode(mu);
		short[] C = Matrix_add(V, EncodedMU, nbar, mbar);
		// 14. c2 = Frodo.Pack(C)
		byte[] c2 = Pack(C);
		// 15. ss = SHAKE(c1 || c2 || salt || k, len_ss)
		// ct = c1 || c2 || salt   (salt is empty for eFrodoKEM)
		JavaSystem.Arraycopy(c1, 0, ct, 0, c1.Length);
		JavaSystem.Arraycopy(c2, 0, ct, c1.Length, c2.Length);
		JavaSystem.Arraycopy(salt, 0, ct, c1.Length + c2.Length, len_salt_bytes);
		digest.BlockUpdate(ct, 0, len_ct_bytes);
		digest.BlockUpdate(k, 0, len_k_bytes);
		digest.OutputFinal(ss, 0, len_s_bytes);
	}

	private short[] Matrix_sub(short[] X, short[] Y) {
		int qMask = q - 1;
		short[] res = new short[mbar * nbar];
		for (int i = 0; i < mbar; i++) {
			for (int j = 0; j < nbar; j++) {
				res[i * nbar + j] = (short)((X[i * nbar + j] - Y[i * nbar + j]) & qMask);
			}
		}
		return res;
	}

	private byte[] Decode(short[] @in) {
		int index = 0;
		int npieces_word = 8;
		int nwords = (nbar * nbar) / 8;
		short maskex = (short)((1 << B) - 1);
		short maskq = (short)((1 << D) - 1);
		byte[] @out = new byte[npieces_word * B];
		for (int i = 0; i < nwords; i++) {
			long templong = 0;
			for (int j = 0; j < npieces_word; j++) {
				// temp = floor(in*2^{-11}+0.5)
				short temp = (short)(((@in[index] & maskq) + (1 << (D - B - 1))) >> (D - B));
				templong |= ((long)(temp & maskex)) << (B * j);
				index++;
			}
			for (int j = 0; j < B; j++) {
				@out[i * B + j] = (byte)((templong >> (8 * j)) & 0xFF);
			}
		}
		return @out;
	}

	public virtual void Kem_dec(byte[] ss, byte[] ct, byte[] sk) {
		// a SHAKE instance is mutable state, so it is built per call rather than shared -
		// an engine may be reached concurrently through a cached extractor or generator
		IXof digest = new ShakeDigest(256);
		// Parse ct = c1 || c2 || salt
		int offset = 0;
		int length = mbar * n * D / 8;
		byte[] c1 = Arrays.CopyOfRange(ct, offset, offset + length);
		offset += length;
		length = mbar * nbar * D / 8;
		byte[] c2 = Arrays.CopyOfRange(ct, offset, offset + length);
		// salt (salted variant): the trailing len_salt_bytes of ct; empty for eFrodoKEM
		offset += length;
		byte[] salt = Arrays.CopyOfRange(ct, offset, offset + len_salt_bytes);
		// Parse sk = (s || seedA || b, S^T, pkh)
		offset = len_s_bytes + len_seedA_bytes;
		length = (D * n * nbar) / 8;
		byte[] b = Arrays.CopyOfRange(sk, offset, offset + length);
		offset += length;
		length = n * nbar * 16 / 8;
		byte[] Sbytes = Arrays.CopyOfRange(sk, offset, offset + length);
		short[] Stransposed = new short[nbar * n];
		for (int i = 0; i < nbar; i++) {
			for (int j = 0; j < n; j++) {
				Stransposed[i * n + j] = global::Org.BouncyCastle.Crypto.Utilities.Pack.LittleEndianToShort(Sbytes, i * n * 2 + j * 2);
			}
		}
		short[] S = Matrix_transpose(Stransposed, n);
		offset += length;
		length = len_pkh_bytes;
		byte[] pkh = Arrays.CopyOfRange(sk, offset, offset + length);
		// 1. B' = Frodo.Unpack(c1, mbar, n)
		short[] Bprime = Unpack(c1, mbar, n);
		// 2. C = Frodo.Unpack(c2, mbar, nbar)
		short[] C = Unpack(c2, mbar, nbar);
		// 3. M = C - B' S
		short[] BprimeS = Matrix_mul(Bprime, mbar, n, S, nbar);
		short[] M = Matrix_sub(C, BprimeS);
		// 4. mu' = Frodo.Decode(M)
		byte[] muprime = Decode(M);
		// 5. Parse pk = seedA || b  (done above)
		// 6. seedSE' || k' = SHAKE(pkh || mu' || salt, len_seedSE + len_k) (length in bits)
		//    (salt is empty for eFrodoKEM)
		byte[] seedSEprime_kprime = new byte[len_seedSE_bytes + len_k_bytes];
		digest.BlockUpdate(pkh, 0, len_pkh_bytes);
		digest.BlockUpdate(muprime, 0, len_mu_bytes);
		digest.BlockUpdate(salt, 0, len_salt_bytes);
		digest.OutputFinal(seedSEprime_kprime, 0, len_seedSE_bytes + len_k_bytes);
		byte[] K = Arrays.CopyOfRange(seedSEprime_kprime, len_seedSE_bytes, len_seedSE_bytes + len_k_bytes);
		// 7. r = SHAKE(0x96 || seedSE', 2*mbar*n + mbar*nbar*len_chi) (length in bits)
		byte[] rbytes = new byte[(2 * mbar * n + mbar * nbar) * len_chi_bytes];
		digest.Update(unchecked((byte)(0x96)));
		digest.BlockUpdate(seedSEprime_kprime, 0, len_seedSE_bytes);
		digest.OutputFinal(rbytes, 0, rbytes.Length);
		short[] r = global::Org.BouncyCastle.Crypto.Utilities.Pack.LittleEndianToShort(rbytes, 0, rbytes.Length / 2);
		// 8. S' = Frodo.SampleMatrix(r[0 .. mbar*n-1], mbar, n)
		short[] Sprime = Sample_matrix(r, 0, mbar, n);
		// 9. E' = Frodo.SampleMatrix(r[mbar*n .. 2*mbar*n-1], mbar, n)
		short[] Eprime = Sample_matrix(r, mbar * n, mbar, n);
		// 10. A = Frodo.Gen(seedA)
		short[] A = gen.GenMatrix(sk, len_s_bytes, len_seedA_bytes);
		// 11. B'' = S' A + E'
		short[] Bprimeprime = Matrix_add(Matrix_mul(Sprime, mbar, n, A, n), Eprime, mbar, n);
		// 12. E'' = Frodo.SampleMatrix(r[2*mbar*n .. 2*mbar*n + mbar*nbar-1], mbar, n)
		short[] Eprimeprime = Sample_matrix(r, 2 * mbar * n, mbar, nbar);
		// 13. B = Frodo.Unpack(b, n, nbar)
		short[] B = Unpack(b, n, nbar);
		// 14. V = S' B + E''
		short[] V = Matrix_add(Matrix_mul(Sprime, mbar, n, B, nbar), Eprimeprime, mbar, nbar);
		// 15. C' = V + Frodo.Encode(muprime)
		short[] Cprime = Matrix_add(V, Encode(muprime), mbar, nbar);
		// 16. (in constant time) kbar = kprime if (B' || C == B'' || C') else kbar = s
		// Needs to avoid branching on secret data as per:
		// Qian Guo, Thomas Johansson, Alexander Nilsson. A key-recovery timing attack on post-quantum
		// primitives using the Fujisaki-Okamoto transformation and its application on FrodoKEM. In CRYPTO 2020.
		int use_kprime = Ctverify(Bprime, C, Bprimeprime, Cprime);
		Bytes.CMov(K.Length, ~use_kprime, sk, K);
		// 17. ss = SHAKE(c1 || c2 || salt || kbar, len_ss) (length in bits)
		//     (salt is empty for eFrodoKEM)
		digest.BlockUpdate(c1, 0, c1.Length);
		digest.BlockUpdate(c2, 0, c2.Length);
		digest.BlockUpdate(salt, 0, len_salt_bytes);
		digest.BlockUpdate(K, 0, K.Length);
		digest.OutputFinal(ss, 0, len_ss_bytes);
	}

	private static int Ctverify(short[] a1, short[] a2, short[] b1, short[] b2) {
		int r = 0;
		for (int i = 0; i < a1.Length; i++) {
			r |= a1[i] ^ b1[i];
		}
		for (int i = 0; i < a2.Length; i++) {
			r |= a2[i] ^ b2[i];
		}
		return unchecked((int)(Nat.CZero(unchecked((uint)(r)))));
	}

	private static void Sample(short[] cdf, short[] r, int rOff, short[] s) {
		// Fills 's' with samples from the noise distribution 'cdf' using pseudo-random values 'r[rOff..]'
		for (int i = 0, n = s.Length; i < n; ++i) {
			int sample = 0;
			int r_i = r[rOff + i] & 0xFFFF;
			int prnd = r_i >>> 1;
			// Drop the least significant bit
			int sign = r_i & 1;
			// Pick the least significant bit
			for (int j = 0; j < cdf.Length - 1; ++j) {
				// Constant time comparison: 1 if cdf[j] < prnd, 0 otherwise.
				sample += (cdf[j] - prnd) >>> 31;
			}
			// Assuming that sign is either 0 or 1, flips sample iff sign = 1
			sample = ((-sign) ^ sample) + sign;
			s[i] = (short)sample;
		}
	}
}
