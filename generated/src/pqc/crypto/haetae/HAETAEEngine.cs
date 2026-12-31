namespace Org.BouncyCastle.Pqc.Crypto.Haetae;

using Org.BouncyCastle.Sharpen;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

internal partial class HaetaeEngine {
	private readonly HaetaeParameters @params;

	private const int SHAKE128_RATE = 168;

	// bytes per block
	private const int SHAKE256_RATE = 136;

	// bytes per block
	private const int QINV = 940508161;

	private const int FFT_N = 256;

	private const int FFT_LOGN = 8;

	private const int F = -29720;

	private const int MONT = 14321;

	private const int MONTSQ = 4214;

	private const long MASK48 = (1L << 48) - 1;

	private const long DQREC = 33287;

	private const int RANS_BYTE_L = (1 << 23);

	private readonly int H_CUT;

	private const int SCALE_BITS = 10;

	private const int CDTLEN = 64;

	private const int GAUSS_RAND = 72 + 16 + 48;

	// 136
	private const int GAUSS_RAND_BYTES = (GAUSS_RAND + 7) / 8;

	// 17
	private const int POLY_HYPERBALL_BUFLEN = GAUSS_RAND_BYTES * HaetaeParameters.N;

	private const int POLY_HYPERBALL_NBLOCKS = (POLY_HYPERBALL_BUFLEN + SHAKE256_RATE - 1) / SHAKE256_RATE;

	// QREC = ceil(2^32 / HAETAE_Q) used in freeze()
	private const int QREC = 66575;

	private static readonly int[] ZETAS;

	private static readonly int[] brv8;

	private static readonly long[] CDT;

	// Static array of precomputed twiddle factors for the FFT
	private static readonly HaetaeEngine.ComplexFp32_16[] roots;

	internal HaetaeEngine(HaetaeParameters @params) {
		this.@params = @params;
		this.H_CUT = ((@params.M_h - 1) >> 1);
	}

	/// <summary>
	/// Expands matrix A of size K x M using seed rho.
	/// matA[i][j] is a polynomial (int array of length N).
	/// </summary>
	/// <param name="matA">output array: [K][M][N]</param>
	/// <param name="rho">seed of length SEED_BYTES</param>
	public virtual void Polymatkm_expand_matA(int[][][] matA, byte[] rho) {
		for (int i = 0; i < @params.K; i++) {
			for (int j = 0; j < @params.M; j++) {
				Poly_uniform(matA[i][j], rho, (short)((i << 8) + j));
			}
		}
	}

	/// <summary>Fills polynomial a with coefficients uniformly in [0, Q-1].</summary>
	/// <param name="a">output polynomial (length N)</param>
	/// <param name="seed">seed of length SEED_BYTES</param>
	/// <param name="nonce">16-bit domain separator</param>
	public virtual void Poly_uniform(int[] a, byte[] seed, short nonce) {
		// Initialize SHAKE-128 with seed and nonce
		ShakeDigest shake = new ShakeDigest(128);
		shake.BlockUpdate(seed, 0, HaetaeParameters.SeedBytes);
		// nonce as 2 bytes little-endian
		shake.Update((byte)(nonce & 0xFF));
		shake.Update((byte)((nonce >> 8) & 0xFF));
		// Buffer to hold one block plus leftover bytes
		byte[] buf = new byte[SHAKE128_RATE + 2];
		int bufPos = 0;
		int bufLen = 0;
		int ctr = 0;
		while (ctr < HaetaeParameters.N) {
			// If not enough bytes for next coefficient, refill buffer
			if (bufLen - bufPos < 2) {
				// Move remaining bytes to start of buffer
				int rem = bufLen - bufPos;
				if (rem > 0) {
					JavaSystem.Arraycopy(buf, bufPos, buf, 0, rem);
				}
				// Squeeze one full block (SHAKE128_RATE bytes) after the remainder
				shake.Output(buf, rem, SHAKE128_RATE);
				bufPos = 0;
				bufLen = rem + SHAKE128_RATE;
			}
			// Read 16-bit little-endian value
			int t = (buf[bufPos++] & 0xFF) | ((buf[bufPos++] & 0xFF) << 8);
			if (t < HaetaeParameters.Q) {
				a[ctr++] = t;
			}
		}
	}

	/// <summary>
	/// Rejection sampling helper (used internally).
	/// Returns number of accepted coefficients.
	/// </summary>
	private int Rej_uniform(int[] a, int start, int len, byte[] buf, int buflen) {
		int ctr = 0;
		int pos = 0;
		while (ctr < len && pos + 1 < buflen) {
			int t = (buf[pos++] & 0xFF) | ((buf[pos++] & 0xFF) << 8);
			if (t < HaetaeParameters.Q) {
				a[start + ctr] = t;
				ctr++;
			}
		}
		return ctr;
	}

	/// <summary>Expands secret vectors u (size M) and v (size K) using SHAKE-256.</summary>
	/// <param name="u">output vector u: [M][N]</param>
	/// <param name="v">output vector v: [K][N]</param>
	/// <param name="seed">seed of length CRH_BYTES (64 bytes)</param>
	/// <param name="nonce">starting nonce (incremented for each polynomial)</param>
	public virtual void Polyvecmk_expand_S(int[][] u, int[][] v, byte[] seed, short nonce) {
		int n = nonce & 0xFFFF;
		for (int i = 0; i < @params.M; i++) {
			Poly_uniform_eta(u[i], seed, (short)(n++));
		}
		for (int i = 0; i < @params.K; i++) {
			Poly_uniform_eta(v[i], seed, (short)(n++));
		}
	}

	/// <summary>Fills polynomial a with coefficients in {-1, 0, 1} using rejection sampling.</summary>
	/// <param name="a">output polynomial (length N)</param>
	/// <param name="seed">seed of length CRH_BYTES</param>
	/// <param name="nonce">16-bit domain separator</param>
	public virtual void Poly_uniform_eta(int[] a, byte[] seed, short nonce) {
		ShakeDigest shake = new ShakeDigest(256);
		shake.BlockUpdate(seed, 0, HaetaeParameters.CrhBytes);
		shake.Update((byte)(nonce & 0xFF));
		shake.Update((byte)((nonce >> 8) & 0xFF));
		// Buffer large enough for one block plus leftover bytes
		byte[] buf = new byte[SHAKE256_RATE + 4];
		int bufPos = 0;
		int bufLen = 0;
		int ctr = 0;
		while (ctr < HaetaeParameters.N) {
			// If buffer is empty or nearly exhausted, refill
			if (bufLen - bufPos < 1) {
				// Move any remaining bytes to the start
				int rem = bufLen - bufPos;
				if (rem > 0) {
					JavaSystem.Arraycopy(buf, bufPos, buf, 0, rem);
				}
				// Squeeze one full block (SHAKE256_RATE bytes)
				shake.Output(buf, rem, SHAKE256_RATE);
				bufPos = 0;
				bufLen = rem + SHAKE256_RATE;
			}
			int t = buf[bufPos++] & 0xFF;
			if (t < 243) {
				// Process up to 5 coefficients from this byte
				// First coefficient
				a[ctr++] = Mod3(t);
				if (ctr >= HaetaeParameters.N) {
					break;
				}
				// Second coefficient
				int t2 = (t * 171) >>> 9;
				// equivalent to (t * 171) >> 9
				a[ctr++] = Mod3(t2);
				if (ctr >= HaetaeParameters.N) {
					break;
				}
				// Third coefficient
				t2 = (t2 * 171) >>> 9;
				a[ctr++] = Mod3_leq26(t2);
				if (ctr >= HaetaeParameters.N) {
					break;
				}
				// Fourth coefficient
				t2 = (t2 * 171) >>> 9;
				a[ctr++] = Mod3_leq8(t2);
				if (ctr >= HaetaeParameters.N) {
					break;
				}
				// Fifth coefficient
				t2 = (t2 * 171) >>> 9;
				a[ctr++] = t2 - 3 * (t2 >>> 1);
			}
		}
	}

	/// <summary>
	/// Reduce an unsigned byte modulo 3 (value may be up to 255).
	/// Returns a value in {0, 1, 2}.
	/// </summary>
	private static int Mod3(int t) {
		int r = (t >>> 4) + (t & 0xF);
		r = (r >>> 2) + (r & 3);
		r = (r >>> 2) + (r & 3);
		r = (r >>> 2) + (r & 3);
		return r - 3 * (r >>> 1);
	}

	/// <summary>Reduce a value t ≤ 26 modulo 3.</summary>
	private static int Mod3_leq26(int t) {
		int r = (t >>> 4) + (t & 0xF);
		r = (r >>> 2) + (r & 3);
		r = (r >>> 2) + (r & 3);
		return r - 3 * (r >>> 1);
	}

	/// <summary>Reduce a value t ≤ 8 modulo 3.</summary>
	private static int Mod3_leq8(int t) {
		int r = (t >>> 2) + (t & 3);
		r = (r >>> 2) + (r & 3);
		return r - 3 * (r >>> 1);
	}

	/// <summary>Montgomery reduction: maps a 64‑bit value to [0, Q-1].</summary>
	/// <param name="a">64‑bit signed integer (product of two ints)</param>
	/// <returns>reduced value modulo Q in [0, Q-1]</returns>
	/// <remarks>
	/// Computes (a * QINV) mod 2^32, multiplies by Q, subtracts from a,
	/// and takes the upper 32 bits.
	/// </remarks>
	private static int MontgomeryReduce(long a) {
		int t = (int)a * QINV;
		// low 32 bits of a * QINV
		long tt = a - ((long)t * HaetaeParameters.Q);
		return (int)(tt >> 32);
	}

	/// <summary>In‑place forward NTT on an array of length N = 256.</summary>
	/// <param name="a">input/output array (modified in place)</param>
	private void Ntt(int[] a) {
		int k = 0;
		int j;
		for (int len = 128; len > 0; len >>= 1) {
			for (int start = 0; start < HaetaeParameters.N; start = j + len) {
				int zeta = ZETAS[++k];
				for (j = start; j < start + len; ++j) {
					int t = MontgomeryReduce((long)zeta * a[j + len]);
					a[j + len] = a[j] - t;
					a[j] = a[j] + t;
				}
			}
		}
	}

	/// <summary>Applies NTT to a single polynomial.</summary>
	/// <param name="a">polynomial (int array of length N)</param>
	public virtual void PolyNtt(int[] a) {
		Ntt(a);
	}

	/// <summary>Applies NTT to a polynomial vector of length M.</summary>
	/// <param name="x">vector of M polynomials (2D int array: [M][N])</param>
	public virtual void PolyvecmNtt(int[][] x) {
		for (int i = 0; i < @params.M; i++) {
			PolyNtt(x[i]);
		}
	}

	/// <summary>Applies NTT to a polynomial vector of length K.</summary>
	/// <param name="x">vector of K polynomials (2D int array: [K][N])</param>
	public virtual void PolyveckNtt(int[][] x) {
		for (int i = 0; i < @params.K; i++) {
			PolyNtt(x[i]);
		}
	}

	/// <summary>Computes t = mat * v  (matrix-vector product in NTT domain).</summary>
	/// <param name="t">output vector of length K (each polynomial of length N)</param>
	/// <param name="mat">matrix of size K x M (each entry is a polynomial)</param>
	/// <param name="v">input vector of length M</param>
	public virtual void PolymatkmPointwiseMontgomery(int[][] t, int[][][] mat, int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			PolyvecmPointwiseAccMontgomery(t[i], mat[i], v);
		}
	}

	/// <summary>
	/// Accumulates pointwise products of two polynomial vectors u and v into w.
	/// w = sum_{j=0}^{M-1} (u_j ∘ v_j)   (pointwise multiplication)
	/// </summary>
	/// <param name="w">output polynomial (length N)</param>
	/// <param name="u">first vector (M polynomials)</param>
	/// <param name="v">second vector (M polynomials)</param>
	private void PolyvecmPointwiseAccMontgomery(int[] w, int[][] u, int[][] v) {
		PolyPointwiseMontgomery(w, u[0], v[0]);
		for (int j = 1; j < @params.M; j++) {
			PolyAccPointwiseMontgomery(w, u[j], v[j]);
		}
	}

	/// <summary>
	/// Pointwise multiplication of two polynomials: c[i] = a[i] * b[i] mod Q.
	/// Coefficients are assumed to be in Montgomery domain.
	/// </summary>
	/// <param name="c">output polynomial (length N)</param>
	/// <param name="a">first input polynomial</param>
	/// <param name="b">second input polynomial</param>
	private void PolyPointwiseMontgomery(int[] c, int[] a, int[] b) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			c[i] = MontgomeryReduce((long)a[i] * b[i]);
		}
	}

	private void PolyAccPointwiseMontgomery(int[] w, int[] a, int[] b) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			w[i] += MontgomeryReduce((long)a[i] * b[i]);
		}
	}

	/// <summary>
	/// Adds two polynomials: c = a + b.
	/// No modular reduction is performed; coefficients may exceed Q.
	/// (Used internally in accumulation.)
	/// </summary>
	/// <param name="c">result polynomial (may alias a or b)</param>
	/// <param name="a">first polynomial</param>
	/// <param name="b">second polynomial</param>
	private void PolyAdd(int[] c, int[] a, int[] b) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			c[i] = a[i] + b[i];
		}
	}

	/// <summary>
	/// Inverse NTT and multiplication by Montgomery factor 2^32.
	/// In-place. Input coefficients are expected to be small enough.
	/// </summary>
	/// <param name="a">polynomial coefficients (length N)</param>
	private void InvnttTomont(int[] a) {
		int k = 256;
		int j;
		for (int len = 1; len < HaetaeParameters.N; len <<= 1) {
			for (int start = 0; start < HaetaeParameters.N; start = j + len) {
				int zeta = -ZETAS[--k];
				for (j = start; j < start + len; j++) {
					int t = a[j];
					a[j] = t + a[j + len];
					a[j + len] = t - a[j + len];
					a[j + len] = MontgomeryReduce((long)zeta * a[j + len]);
				}
			}
		}
		// Multiply by f = mont^2 / 256
		for (j = 0; j < HaetaeParameters.N; j++) {
			a[j] = MontgomeryReduce(unchecked((long)F) * a[j]);
		}
	}

	/// <summary>Applies inverse NTT + Montgomery factor to a single polynomial.</summary>
	/// <param name="a">polynomial (length N)</param>
	public virtual void PolyInvnttTomont(int[] a) {
		InvnttTomont(a);
	}

	/// <summary>Applies inverse NTT + Montgomery factor to a polynomial vector of length K.</summary>
	/// <param name="x">vector of K polynomials (K x N)</param>
	public virtual void PolyveckInvnttTomont(int[][] x) {
		for (int i = 0; i < @params.K; i++) {
			PolyInvnttTomont(x[i]);
		}
	}

	/// <summary>Vector addition: w = u + v (element-wise, no reduction).</summary>
	/// <param name="w">result vector (may alias u or v)</param>
	/// <param name="u">first operand</param>
	/// <param name="v">second operand</param>
	public virtual void PolyveckAdd(int[][] w, int[][] u, int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			PolyAdd(w[i], u[i], v[i]);
		}
	}

	/// <summary>Freezes a polynomial vector: reduces each coefficient to [0, Q-1].</summary>
	/// <param name="v">vector of K polynomials</param>
	public virtual void PolyveckFreeze(int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			PolyFreeze(v[i]);
		}
	}

	/// <summary>Freezes a polynomial: reduces each coefficient to [0, Q-1].</summary>
	/// <param name="a">polynomial (length N)</param>
	public virtual void PolyFreeze(int[] a) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			a[i] = Freeze(a[i]);
		}
	}

	/// <summary>
	/// Standard representative r = a mod^+ Q.
	/// Assumes input is in range [-2Q, 2Q] (or similar).
	/// </summary>
	/// <param name="a">finite field element</param>
	/// <returns>r in [0, Q-1]</returns>
	private int Freeze(int a) {
		// t = (a * QREC) >> 32  (approximate division by Q)
		long t = ((long)a * QREC) >> 32;
		long r = a - t * HaetaeParameters.Q;
		// -2Q < r < 2Q
		r += (r >> 31) & HaetaeParameters.Dq;
		// 0 <= r < 2Q
		r -= ~((r - HaetaeParameters.Q) >> 31) & HaetaeParameters.Q;
		// 0 <= r < Q
		return (int)r;
	}

	/// <summary>Decomposes a coefficient into high and low parts.</summary>
	/// <remarks>
	/// The low part is in {-1, 0, 1} and satisfies: <c>a = 2 * high + low</c>.
	/// Returned packed as <c>((high &amp; 0xFFFFFFFFL) &lt;&lt; 32) | (low &amp; 0xFFFFFFFFL)</c>.
	/// </remarks>
	private static long DecomposeVkPacked(int a) {
		int low = a & 1;
		low -= (((a >> 1) & low) << 1);
		return (((long)((a - low) >> 1)) << 32) | (low & 0xFFFFFFFFL);
	}

	/// <summary>Decomposes a polynomial vector v into high and low parts.</summary>
	/// <param name="v0">output vector for low parts (modified in place)</param>
	/// <param name="v">input/output vector for high parts (modified in place)</param>
	/// <remarks>On return, <c>v</c> contains the high parts and <c>v0</c> contains the low parts.</remarks>
	public virtual void PolyveckDecomposeVk(int[][] v0, int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			int[] vi = v[i];
			int[] v0i = v0[i];
			for (int j = 0; j < HaetaeParameters.N; j++) {
				long packed = DecomposeVkPacked(vi[j]);
				vi[j] = (int)(packed >>> 32);
				v0i[j] = (int)packed;
			}
		}
	}

	/// <summary>Vector subtraction: w = u - v (element-wise, no modular reduction).</summary>
	/// <param name="w">result vector (may alias u or v)</param>
	/// <param name="u">first operand</param>
	/// <param name="v">second operand</param>
	public virtual void PolyveckSub(int[][] w, int[][] u, int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			PolySub(w[i], u[i], v[i]);
		}
	}

	/// <summary>Polynomial subtraction: c = a - b (element-wise, no reduction).</summary>
	/// <param name="c">result polynomial</param>
	/// <param name="a">first operand</param>
	/// <param name="b">second operand</param>
	private void PolySub(int[] c, int[] a, int[] b) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			c[i] = a[i] - b[i];
		}
	}

	/// <summary>
	/// Multiply two fixed‑point numbers and round to 16 fractional bits.
	/// Equivalent to: (x * y + (1 &lt;&lt; 15)) &gt;&gt; 16
	/// </summary>
	private static int Mulrnd16(int x, int y) {
		long r = ((long)x * (long)y) + (1L << 15);
		return (int)(r >> 16);
	}

	/// <summary>Real part of complex multiplication: a.real * b.real - a.imag * b.imag</summary>
	private static int ComplexMulReal(HaetaeEngine.ComplexFp32_16 a, HaetaeEngine.ComplexFp32_16 b) {
		return Mulrnd16(a.real, b.real) - Mulrnd16(a.imag, b.imag);
	}

	/// <summary>Imaginary part of complex multiplication: a.real * b.imag + a.imag * b.real</summary>
	private static int ComplexMulImag(HaetaeEngine.ComplexFp32_16 a, HaetaeEngine.ComplexFp32_16 b) {
		return Mulrnd16(a.real, b.imag) + Mulrnd16(a.imag, b.real);
	}

	/// <summary>Multiply two complex numbers, store result in r.</summary>
	private static void ComplexMul(HaetaeEngine.ComplexFp32_16 r, HaetaeEngine.ComplexFp32_16 x, HaetaeEngine.ComplexFp32_16 y) {
		r.real = ComplexMulReal(x, y);
		r.imag = ComplexMulImag(x, y);
	}

	/// <summary>Squared absolute value of a complex number (real² + imag²).</summary>
	private static int ComplexFpSqabs(HaetaeEngine.ComplexFp32_16 x) {
		return Mulrnd16(x.real, x.real) + Mulrnd16(x.imag, x.imag);
	}

	// ---------- FFT ----------
	/// <summary>
	/// Initializes FFT input array with polynomial coefficients multiplied by twiddle factors.
	/// Performs bit‑reversal permutation.
	/// </summary>
	/// <param name="r">output complex array (size FFT_N)</param>
	/// <param name="x">input polynomial (length N = 256)</param>
	private void FftInitAndBitrev(HaetaeEngine.ComplexFp32_16[] r, int[] x) {
		for (int i = 0; i < FFT_N; i++) {
			int invI = brv8[i];
			// placeholder – actual bit‑reversal may differ
			int c = x[i];
			// polynomial coefficient
			r[invI].real = c * roots[i].real;
			r[invI].imag = c * roots[i].imag;
		}
	}

	/// <summary>In‑place decimation‑in‑time FFT.</summary>
	/// <param name="data">input/output array (size FFT_N)</param>
	private void Fft(HaetaeEngine.ComplexFp32_16[] data) {
		for (int r = 1; r <= FFT_LOGN; r++) {
			int m = 1 << r;
			int md2 = m >>> 1;
			for (int n = 0; n < FFT_N; n += m) {
				for (int k = 0; k < md2; k++) {
					int even = n + k;
					int odd = even + md2;
					int twid = k << (FFT_LOGN - r + 1);
					HaetaeEngine.ComplexFp32_16 u = new HaetaeEngine.ComplexFp32_16(data[even].real, data[even].imag);
					HaetaeEngine.ComplexFp32_16 t = new HaetaeEngine.ComplexFp32_16();
					ComplexMul(t, roots[twid], data[odd]);
					//                    System.out.print("r: "+ r + " n: "+ n + " k: "+ k+ " even: "+ even + " odd: "+ odd +
					//                        " data[" +even+"]: "+data[even].real + " "+data[even].imag + " data[" +odd+"]: "+data[odd].real + " "+data[odd].imag +
					//                        "roots[" +twid+"]: "+ roots[twid].real + " "+ roots[twid].imag);
					data[even].real = u.real + t.real;
					data[even].imag = u.imag + t.imag;
					data[odd].real = u.real - t.real;
					data[odd].imag = u.imag - t.imag;
					//System.out.println(" data[" +even+"]: "+data[even].real + " "+data[even].imag + " data[" +odd+"]: "+data[odd].real + " "+data[odd].imag);
				}
			}
		}
	}

	// ---------- Branchless min/max swap (djbsort) ----------
	/// <summary>
	/// Branchless min/max swap (djbsort). Returns packed
	/// <c>(max &lt;&lt; 32) | (min &amp; 0xFFFFFFFFL)</c>.
	/// </summary>
	private static long MinmaxPacked(int a, int b) {
		int ab = b ^ a;
		int c = b - a;
		c ^= ab & (c ^ b);
		c >>= 31;
		c &= ab;
		return ((long)(b ^ c) << 32) | ((a ^ c) & 0xFFFFFFFFL);
	}

	// ---------- Singular Value Computation ----------
	/// <summary>
	/// Computes the singular value of the secret key (s1, s2).
	/// Used during key generation to reject weak keys.
	/// </summary>
	/// <param name="s1">secret vector of length M (M x N)</param>
	/// <param name="s2">secret vector of length K (K x N)</param>
	/// <returns>the squared singular value metric</returns>
	public virtual long PolyvecmkSkSingularValue(int[][] s1, int[][] s2) {
		HaetaeEngine.ComplexFp32_16[] input = new HaetaeEngine.ComplexFp32_16[FFT_N];
		for (int i = 0; i < FFT_N; i++) {
			input[i] = new HaetaeEngine.ComplexFp32_16();
		}
		int[] sum = new int[HaetaeParameters.N];
		int tau = @params.Tau;
		int bestmSize = HaetaeParameters.N / tau + 1;
		int[] bestm = new int[bestmSize];
		// Process s1 (M polynomials)
		for (int i = 0; i < @params.M; i++) {
			FftInitAndBitrev(input, s1[i]);
			Fft(input);
			for (int j = 0; j < HaetaeParameters.N; j++) {
				sum[j] += ComplexFpSqabs(input[j]);
			}
		}
		// Process s2 (K polynomials)
		for (int i = 0; i < @params.K; i++) {
			FftInitAndBitrev(input, s2[i]);
			Fft(input);
			for (int j = 0; j < HaetaeParameters.N; j++) {
				sum[j] += ComplexFpSqabs(input[j]);
			}
		}
		// Compute bestm (maximum of subsets of size tau)
		JavaSystem.Arraycopy(sum, 0, bestm, 0, bestmSize);
		for (int i = bestmSize; i < HaetaeParameters.N; i++) {
			int val = sum[i];
			for (int j = 0; j < bestmSize; j++) {
				long packed = MinmaxPacked(val, bestm[j]);
				val = (int)packed;
				bestm[j] = (int)(packed >>> 32);
			}
		}
		// Find minimum among bestm
		int min = bestm[0];
		for (int i = 1; i < bestmSize; i++) {
			min = (int)MinmaxPacked(min, bestm[i]);
		}
		// Multiply by appropriate factor and accumulate result
		long res = 0;
		int nModTau = HaetaeParameters.N % tau;
		for (int i = 0; i < bestmSize; i++) {
			// fac = (min != bestm[i]) ? tau : nModTau
			int diff = min - bestm[i];
			int fac = (diff >> 31);
			// all ones if bestm[i] != min
			fac = (fac & tau) | ((~fac) & nModTau);
			int val = bestm[i] + 0x10200;
			// add bias and prepare rounding
			val >>= 10;
			// round off 10 bits
			val *= fac;
			res += val;
		}
		return (res + (1L << 5)) >> 6;
		// final rounding
	}

	/// <summary>Packs a public key: [seed (32 bytes) | b (K * polyq_packed_bytes)].</summary>
	/// <param name="vk">output byte array of length CRYPTO_PUBLICKEYBYTES</param>
	/// <param name="b">vector b (K polynomials)</param>
	/// <param name="seed">32-byte seed</param>
	public virtual void PackVk(byte[] vk, int[][] b, byte[] seed) {
		JavaSystem.Arraycopy(seed, 0, vk, 0, HaetaeParameters.SeedBytes);
		int offset = HaetaeParameters.SeedBytes;
		int polyqPackedBytes = @params.PolyqPackedBytes;
		for (int i = 0; i < @params.K; i++) {
			PackPolyQ(vk, offset + i * polyqPackedBytes, b[i]);
		}
	}

	/// <summary>Packs a polynomial with coefficients modulo Q.</summary>
	private void PackPolyQ(byte[] r, int offset, int[] a) {
		if (@params == HaetaeParameters.haetae5) {
			// Mode 5: simple 2 bytes per coefficient (16 bits)
			for (int i = 0; i < HaetaeParameters.N; i++) {
				int coeff = a[i];
				r[offset + 2 * i] = (byte)(coeff & 0xFF);
				r[offset + 2 * i + 1] = (byte)((coeff >> 8) & 0xFF);
			}
		}
		else {
			// Mode 2 & 3: compress 8 coefficients into 15 bytes
			for (int i = 0; i < (HaetaeParameters.N >> 3); i++) {
				int bIdx = offset + 15 * i;
				int dIdx = 8 * i;
				int c0 = a[dIdx];
				int c1 = a[dIdx + 1];
				int c2 = a[dIdx + 2];
				int c3 = a[dIdx + 3];
				int c4 = a[dIdx + 4];
				int c5 = a[dIdx + 5];
				int c6 = a[dIdx + 6];
				int c7 = a[dIdx + 7];
				r[bIdx] = (byte)(c0 & 0xFF);
				r[bIdx + 1] = (byte)(((c0 >> 8) & 0x7F) | ((c1 & 0x01) << 7));
				r[bIdx + 2] = (byte)((c1 >> 1) & 0xFF);
				r[bIdx + 3] = (byte)(((c1 >> 9) & 0x3F) | ((c2 & 0x03) << 6));
				r[bIdx + 4] = (byte)((c2 >> 2) & 0xFF);
				r[bIdx + 5] = (byte)(((c2 >> 10) & 0x1F) | ((c3 & 0x07) << 5));
				r[bIdx + 6] = (byte)((c3 >> 3) & 0xFF);
				r[bIdx + 7] = (byte)(((c3 >> 11) & 0x0F) | ((c4 & 0x0F) << 4));
				r[bIdx + 8] = (byte)((c4 >> 4) & 0xFF);
				r[bIdx + 9] = (byte)(((c4 >> 12) & 0x07) | ((c5 & 0x1F) << 3));
				r[bIdx + 10] = (byte)((c5 >> 5) & 0xFF);
				r[bIdx + 11] = (byte)(((c5 >> 13) & 0x03) | ((c6 & 0x3F) << 2));
				r[bIdx + 12] = (byte)((c6 >> 6) & 0xFF);
				r[bIdx + 13] = (byte)(((c6 >> 14) & 0x01) | ((c7 & 0x7F) << 1));
				r[bIdx + 14] = (byte)((c7 >> 7) & 0xFF);
			}
		}
	}

	/// <summary>Packs a secret key: [vk | s0 | s1 | key].</summary>
	public virtual void PackSk(byte[] sk, byte[] vk, int[][] s0, int[][] s1, byte[] key) {
		// Copy public key first
		JavaSystem.Arraycopy(vk, 0, sk, 0, @params.PublicKeyBytes);
		int offset = @params.PublicKeyBytes;
		// Pack s0 (M polynomials) with eta packing
		int polyEtaPackedBytes = HaetaeParameters.PolyetaPackedBytes;
		for (int i = 0; i < @params.M; i++) {
			PackPolyEta(sk, offset + i * polyEtaPackedBytes, s0[i]);
		}
		offset += @params.M * polyEtaPackedBytes;
		// Pack s1 (K polynomials) with eta or 2*eta packing
		if (@params == HaetaeParameters.haetae2 || @params == HaetaeParameters.haetae3) {
			int poly2EtaPackedBytes = @params.Poly2etaPackedBytes;
			for (int i = 0; i < @params.K; i++) {
				PackPoly2Eta(sk, offset + i * poly2EtaPackedBytes, s1[i]);
			}
			offset += @params.K * poly2EtaPackedBytes;
		}
		else {
			// haetae5
			for (int i = 0; i < @params.K; i++) {
				PackPolyEta(sk, offset + i * polyEtaPackedBytes, s1[i]);
			}
			offset += @params.K * polyEtaPackedBytes;
		}
		// Copy the key seed
		JavaSystem.Arraycopy(key, 0, sk, offset, HaetaeParameters.SeedBytes);
	}

	/// <summary>
	/// Packs a polynomial with coefficients in {-1,0,1}.
	/// Each coefficient is mapped to 2 bits: (eta - coeff) -&gt; {0,1,2}.
	/// </summary>
	private void PackPolyEta(byte[] r, int offset, int[] a) {
		for (int i = 0; i < HaetaeParameters.N / 4; i++) {
			int t0 = HaetaeParameters.Eta - a[4 * i];
			int t1 = HaetaeParameters.Eta - a[4 * i + 1];
			int t2 = HaetaeParameters.Eta - a[4 * i + 2];
			int t3 = HaetaeParameters.Eta - a[4 * i + 3];
			r[offset + i] = (byte)(t0 | (t1 << 2) | (t2 << 4) | (t3 << 6));
		}
	}

	/// <summary>
	/// Packs a polynomial with coefficients in {-2,-1,0,1,2} (for mode 2 &amp; 3).
	/// Each coefficient is mapped to 3 bits: (2*eta - coeff) -&gt; {0,1,2,3,4}.
	/// </summary>
	private void PackPoly2Eta(byte[] r, int offset, int[] a) {
		for (int i = 0; i < HaetaeParameters.N / 8; i++) {
			int t0 = 2 * HaetaeParameters.Eta - a[8 * i];
			int t1 = 2 * HaetaeParameters.Eta - a[8 * i + 1];
			int t2 = 2 * HaetaeParameters.Eta - a[8 * i + 2];
			int t3 = 2 * HaetaeParameters.Eta - a[8 * i + 3];
			int t4 = 2 * HaetaeParameters.Eta - a[8 * i + 4];
			int t5 = 2 * HaetaeParameters.Eta - a[8 * i + 5];
			int t6 = 2 * HaetaeParameters.Eta - a[8 * i + 6];
			int t7 = 2 * HaetaeParameters.Eta - a[8 * i + 7];
			int idx = offset + 3 * i;
			r[idx] = (byte)(t0 | (t1 << 3) | (t2 << 6));
			r[idx + 1] = (byte)((t2 >> 2) | (t3 << 1) | (t4 << 4) | (t5 << 7));
			r[idx + 2] = (byte)((t5 >> 1) | (t6 << 2) | (t7 << 5));
		}
	}

	/// <summary>Internal key pair generation.</summary>
	/// <param name="vk">output public key byte array (length = CRYPTO_PUBLICKEYBYTES)</param>
	/// <param name="sk">output secret key byte array (length = CRYPTO_SECRETKEYBYTES)</param>
	/// <param name="seed">input 32-byte seed (can be randomly generated)</param>
	/// <returns>0 on success</returns>
	public virtual int CryptoSignKeypairInternal(byte[] vk, byte[] sk, byte[] seed) {
		// Buffers for derived seeds
		byte[] seedbuf = new byte[2 * HaetaeParameters.SeedBytes + HaetaeParameters.CrhBytes];
		short counter = 0;
		// Copy initial seed to seedbuf
		JavaSystem.Arraycopy(seed, 0, seedbuf, 0, HaetaeParameters.SeedBytes);
		// Sample seeds using SHAKE-256 (absorb once, then squeeze)
		ShakeDigest shake256 = new ShakeDigest(256);
		shake256.BlockUpdate(seedbuf, 0, HaetaeParameters.SeedBytes);
		// Finalize and squeeze
		shake256.OutputFinal(seedbuf, 0, seedbuf.Length);
		// Actually, we need to call doOutput properly. Let's implement xof256_absorb_once.
		// For simplicity, we'll use a helper method.
		byte[] rhoprime = new byte[HaetaeParameters.SeedBytes];
		byte[] sigma = new byte[HaetaeParameters.CrhBytes];
		byte[] key = new byte[HaetaeParameters.SeedBytes];
		JavaSystem.Arraycopy(seedbuf, 0, rhoprime, 0, HaetaeParameters.SeedBytes);
		JavaSystem.Arraycopy(seedbuf, HaetaeParameters.SeedBytes, sigma, 0, HaetaeParameters.CrhBytes);
		JavaSystem.Arraycopy(seedbuf, HaetaeParameters.SeedBytes + HaetaeParameters.CrhBytes, key, 0, HaetaeParameters.SeedBytes);
		// Expand matrix A (K x M) from rhoprime
		int[][][] A = Arrays.New<int>(@params.K, @params.M, HaetaeParameters.N);
		Polymatkm_expand_matA(A, rhoprime);
		// Secret vectors
		int[][] s1 = Arrays.New<int>(@params.M, HaetaeParameters.N);
		int[][] s2 = Arrays.New<int>(@params.K, HaetaeParameters.N);
		int[][] b = Arrays.New<int>(@params.K, HaetaeParameters.N);
		if (@params == HaetaeParameters.haetae2 || @params == HaetaeParameters.haetae3) {
			// For modes 2 and 3, expand additional vector a
			int[][] a = Arrays.New<int>(@params.K, HaetaeParameters.N);
			PolyveckExpandVecA(a, rhoprime);
			long squaredSingularValue;
			do {
				// Sample secret vectors s1 and s2
				Polyvecmk_expand_S(s1, s2, sigma, counter);
				counter += (short)(@params.M + @params.K);
				// s1hat = NTT(s1)
				int[][] s1hat = DeepCopy(s1);
				PolyvecmNtt(s1hat);
				// b = A * s1hat (pointwise in Montgomery domain)
				PolymatkmPointwiseMontgomery(b, A, s1hat);
				// Inverse NTT + to Montgomery
				PolyveckInvnttTomont(b);
				// b = b + s2
				PolyveckAdd(b, b, s2);
				// b = b + a
				PolyveckAdd(b, b, a);
				// Freeze (reduce mod Q)
				PolyveckFreeze(b);
				// Decompose: b0 = low bits, b = high bits
				int[][] b0 = Arrays.New<int>(@params.K, HaetaeParameters.N);
				PolyveckDecomposeVk(b0, b);
				// s2 = s2 - b0
				PolyveckSub(s2, s2, b0);
				// Compute singular value and check
				squaredSingularValue = PolyvecmkSkSingularValue(s1, s2);
				//System.out.println("counter: " + counter + " b[0][0]: " + b[0][0] + " " + squaredSingularValue);
			} while (squaredSingularValue > @params.Gamma * @params.Gamma * HaetaeParameters.N);
		}
		else {
			// haetae5
			long squaredSingularValue;
			do {
				Polyvecmk_expand_S(s1, s2, sigma, counter);
				counter = unchecked((short)(counter + (@params.M + @params.K)));
				squaredSingularValue = PolyvecmkSkSingularValue(s1, s2);
			} while (squaredSingularValue > @params.Gamma * @params.Gamma * HaetaeParameters.N);
			// b = A * NTT(s1) + NTT(s2)   (in Montgomery domain)
			// deep-copy: cloning the outer array would alias each row's int[]
			// with s1/s2, and the NTT below would corrupt the secret key.
			int[][] s1hat = DeepCopy(s1);
			int[][] s2hat = DeepCopy(s2);
			PolyvecmNtt(s1hat);
			PolyveckNtt(s2hat);
			PolymatkmPointwiseMontgomery(b, A, s1hat);
			PolyveckFromMontgomery(b);
			// convert from Montgomery to normal
			PolyveckAdd(b, b, s2hat);
			PolyveckDoubleNegate(b);
			// b = -2 * b
			PolyveckCaddQ(b);
			// conditional add Q to make positive
		}
		// Pack keys
		PackVk(vk, b, rhoprime);
		PackSk(sk, vk, s1, s2, key);
		return 0;
	}

	/// <summary>Deep copy of a 2D int array.</summary>
	private int[][] DeepCopy(int[][] src) {
		int[][] dst = new int[src.Length][];
		for (int i = 0; i < src.Length; i++) {
			dst[i] = (int[])((int[])src[i].Clone());
		}
		return dst;
	}

	/// <summary>
	/// Expands a polynomial vector v of length K from seed.
	/// Nonce starts at (K &lt;&lt; 8) + M.
	/// </summary>
	/// <param name="v">output vector (K x N)</param>
	/// <param name="seed">32‑byte seed</param>
	public virtual void PolyveckExpandVecA(int[][] v, byte[] seed) {
		short nonce = (short)((@params.K << 8) + @params.M);
		for (int i = 0; i < @params.K; i++) {
			Poly_uniform(v[i], seed, (short)(nonce + i));
		}
	}

	/// <summary>
	/// Converts a polynomial vector from Montgomery domain to normal representation.
	/// Each coefficient is multiplied by MONTSQ and reduced.
	/// </summary>
	/// <param name="v">vector in Montgomery domain (modified in place)</param>
	public virtual void PolyveckFromMontgomery(int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				v[i][j] = MontgomeryReduce((long)v[i][j] * MONTSQ);
			}
		}
	}

	/// <summary>
	/// Multiplies each coefficient by -2 * MONT and reduces.
	/// This is used in Mode 5 to compute -2b in the NTT domain.
	/// </summary>
	/// <param name="v">vector (modified in place)</param>
	public virtual void PolyveckDoubleNegate(int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				v[i][j] = MontgomeryReduce((long)v[i][j] * MONT * -2);
			}
		}
	}

	/// <summary>
	/// Conditionally adds Q to each coefficient to ensure it is in [0, Q-1].
	/// Assumes input is in range (-Q, Q) or similar.
	/// </summary>
	/// <param name="v">vector (modified in place)</param>
	public virtual void PolyveckCaddQ(int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				v[i][j] = Caddq(v[i][j]);
			}
		}
	}

	/// <summary>If a is negative, add Q; otherwise keep a.</summary>
	private static int Caddq(int a) {
		a += (a >> 31) & HaetaeParameters.Q;
		return a;
	}

	/// <summary>Unpacks a polynomial with coefficients modulo Q.</summary>
	/// <param name="r">output polynomial (length N)</param>
	/// <param name="a">input byte array (packed format)</param>
	/// <param name="offset">starting offset in a</param>
	public virtual void UnpackPolyQ(int[] r, byte[] a, int offset) {
		if (@params == HaetaeParameters.haetae5) {
			// Mode 5: 2 bytes per coefficient
			for (int i = 0; i < HaetaeParameters.N; i++) {
				int lo = a[offset + 2 * i] & 0xFF;
				int hi = a[offset + 2 * i + 1] & 0xFF;
				r[i] = (lo | (hi << 8)) & 0xFFFF;
			}
		}
		else {
			// Modes 2 & 3: 8 coefficients in 15 bytes
			for (int i = 0; i < (HaetaeParameters.N >> 3); i++) {
				int bIdx = offset + 15 * i;
				int dIdx = 8 * i;
				r[dIdx] = (a[bIdx] & 0xFF) | ((a[bIdx + 1] & 0x7F) << 8);
				r[dIdx + 1] = (((sbyte)a[bIdx + 1] >> 7) & 0x01) | ((a[bIdx + 2] & 0xFF) << 1) | ((a[bIdx + 3] & 0x3F) << 9);
				r[dIdx + 2] = (((sbyte)a[bIdx + 3] >> 6) & 0x03) | ((a[bIdx + 4] & 0xFF) << 2) | ((a[bIdx + 5] & 0x1F) << 10);
				r[dIdx + 3] = (((sbyte)a[bIdx + 5] >> 5) & 0x07) | ((a[bIdx + 6] & 0xFF) << 3) | ((a[bIdx + 7] & 0x0F) << 11);
				r[dIdx + 4] = (((sbyte)a[bIdx + 7] >> 4) & 0x0F) | ((a[bIdx + 8] & 0xFF) << 4) | ((a[bIdx + 9] & 0x07) << 12);
				r[dIdx + 5] = (((sbyte)a[bIdx + 9] >> 3) & 0x1F) | ((a[bIdx + 10] & 0xFF) << 5) | ((a[bIdx + 11] & 0x03) << 13);
				r[dIdx + 6] = (((sbyte)a[bIdx + 11] >> 2) & 0x3F) | ((a[bIdx + 12] & 0xFF) << 6) | ((a[bIdx + 13] & 0x01) << 14);
				r[dIdx + 7] = (((sbyte)a[bIdx + 13] >> 1) & 0x7F) | ((a[bIdx + 14] & 0xFF) << 7);
			}
		}
	}

	/// <summary>
	/// Expands matrix A of size K x L (where first column is b, others from seed).
	/// This matrix is used in signing (A = [b | 2*A']).
	/// </summary>
	/// <param name="A">output matrix: K x L polynomials (2D array [K][L][N])</param>
	/// <param name="vk">public key byte array</param>
	public virtual void UnpackVk(int[][][] A, byte[] vk) {
		// Extract seed and packed b from vk
		byte[] seed = new byte[HaetaeParameters.SeedBytes];
		JavaSystem.Arraycopy(vk, 0, seed, 0, HaetaeParameters.SeedBytes);
		int[][] b = Arrays.New<int>(@params.K, HaetaeParameters.N);
		int offset = HaetaeParameters.SeedBytes;
		int polyqPackedBytes = @params.PolyqPackedBytes;
		for (int i = 0; i < @params.K; i++) {
			UnpackPolyQ(b[i], vk, offset + i * polyqPackedBytes);
		}
		// Expand A' = PRG(seed) for columns 1..L-1
		PolymatklExpandMatA(A, seed);
		PolymatklDouble(A);
		// multiply all but first column by 2
		// Adjust first column b based on mode
		if (@params == HaetaeParameters.haetae2 || @params == HaetaeParameters.haetae3) {
			// a = expand vector a (size K)
			int[][] a = Arrays.New<int>(@params.K, HaetaeParameters.N);
			PolyveckExpandVecA(a, seed);
			// b = a - 2*b  (since b was doubled first)
			PolyveckDouble(b);
			PolyveckSub(b, a, b);
			PolyveckDouble(b);
			PolyveckNtt(b);
		}
		// Set first column of A to b
		for (int i = 0; i < @params.K; i++) {
			A[i][0] = b[i];
		}
	}

	/// <summary>
	/// Expands the matrix A' of size K x M (M = L-1) from seed.
	/// Places result into columns 1..L-1 of A.
	/// </summary>
	/// <param name="A">matrix to fill (K x L)</param>
	/// <param name="seed">32-byte seed</param>
	private void PolymatklExpandMatA(int[][][] A, byte[] seed) {
		for (int i = 0; i < @params.K; i++) {
			for (int j = 0; j < @params.M; j++) {
				// nonce = (i << 8) + j
				short nonce = (short)((i << 8) + j);
				Poly_uniform(A[i][j + 1], seed, nonce);
			}
		}
	}

	/// <summary>Multiplies every polynomial in columns 1..L-1 by 2.</summary>
	private void PolymatklDouble(int[][][] A) {
		for (int i = 0; i < @params.K; i++) {
			for (int j = 1; j < @params.L; j++) {
				int[] poly = A[i][j];
				for (int k = 0; k < HaetaeParameters.N; k++) {
					poly[k] *= 2;
				}
			}
		}
	}

	/// <summary>
	/// Multiplies every coefficient in the polynomial vector by 2.
	/// No modular reduction is performed.
	/// </summary>
	/// <param name="v">vector of K polynomials (modified in place)</param>
	public virtual void PolyveckDouble(int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				v[i][j] *= 2;
			}
		}
	}

	/// <summary>
	/// Unpacks a polynomial with coefficients in {-1,0,1} (η = 1).
	/// Each byte contains four 2‑bit values.
	/// </summary>
	/// <param name="r">output polynomial (length N)</param>
	/// <param name="a">input byte array (packed format)</param>
	/// <param name="offset">starting offset in a</param>
	public virtual void UnpackPolyEta(int[] r, byte[] a, int offset) {
		for (int i = 0; i < HaetaeParameters.N / 4; i++) {
			int b = a[offset + i] & 0xFF;
			int t0 = (b) & 0x3;
			int t1 = (b >> 2) & 0x3;
			int t2 = (b >> 4) & 0x3;
			int t3 = (b >> 6) & 0x3;
			r[4 * i] = HaetaeParameters.Eta - t0;
			r[4 * i + 1] = HaetaeParameters.Eta - t1;
			r[4 * i + 2] = HaetaeParameters.Eta - t2;
			r[4 * i + 3] = HaetaeParameters.Eta - t3;
		}
	}

	/// <summary>
	/// Unpacks a polynomial with coefficients in {-2,-1,0,1,2} (for modes 2 &amp; 3).
	/// 8 coefficients are stored in 3 bytes (24 bits = 8 * 3 bits).
	/// </summary>
	/// <param name="r">output polynomial (length N)</param>
	/// <param name="a">input byte array (packed format)</param>
	/// <param name="offset">starting offset in a</param>
	public virtual void UnpackPoly2Eta(int[] r, byte[] a, int offset) {
		for (int i = 0; i < HaetaeParameters.N / 8; i++) {
			int idx = offset + 3 * i;
			int b0 = a[idx] & 0xFF;
			int b1 = a[idx + 1] & 0xFF;
			int b2 = a[idx + 2] & 0xFF;
			int t0 = (b0) & 0x7;
			int t1 = (b0 >> 3) & 0x7;
			int t2 = ((b0 >> 6) | (b1 << 2)) & 0x7;
			int t3 = (b1 >> 1) & 0x7;
			int t4 = (b1 >> 4) & 0x7;
			int t5 = ((b1 >> 7) | (b2 << 1)) & 0x7;
			int t6 = (b2 >> 2) & 0x7;
			int t7 = (b2 >> 5) & 0x7;
			r[8 * i] = 2 * HaetaeParameters.Eta - t0;
			r[8 * i + 1] = 2 * HaetaeParameters.Eta - t1;
			r[8 * i + 2] = 2 * HaetaeParameters.Eta - t2;
			r[8 * i + 3] = 2 * HaetaeParameters.Eta - t3;
			r[8 * i + 4] = 2 * HaetaeParameters.Eta - t4;
			r[8 * i + 5] = 2 * HaetaeParameters.Eta - t5;
			r[8 * i + 6] = 2 * HaetaeParameters.Eta - t6;
			r[8 * i + 7] = 2 * HaetaeParameters.Eta - t7;
		}
	}

	/// <summary>
	/// Unpacks a full secret key into the expanded matrix A, secret vectors s0, s1, and the key seed.
	/// </summary>
	/// <param name="A">output expanded matrix of size K x L (from public part)</param>
	/// <param name="s0">output secret vector s0 (length M)</param>
	/// <param name="s1">output secret vector s1 (length K)</param>
	/// <param name="key">output key seed (32 bytes)</param>
	/// <param name="sk">input secret key byte array</param>
	public virtual void UnpackSk(int[][][] A, int[][] s0, int[][] s1, byte[] key, byte[] sk) {
		// Unpack public key part (fills A)
		UnpackVk(A, sk);
		int offset = @params.PublicKeyBytes;
		// Unpack s0 (M polynomials, eta‑packed)
		int polyEtaPackedBytes = HaetaeParameters.PolyetaPackedBytes;
		for (int i = 0; i < @params.M; i++) {
			UnpackPolyEta(s0[i], sk, offset + i * polyEtaPackedBytes);
		}
		offset += @params.M * polyEtaPackedBytes;
		// Unpack s1 (K polynomials, 2*eta‑packed for modes 2/3, eta‑packed for mode 5)
		if (@params == HaetaeParameters.haetae2 || @params == HaetaeParameters.haetae3) {
			int poly2EtaPackedBytes = @params.Poly2etaPackedBytes;
			for (int i = 0; i < @params.K; i++) {
				UnpackPoly2Eta(s1[i], sk, offset + i * poly2EtaPackedBytes);
			}
			offset += @params.K * poly2EtaPackedBytes;
		}
		else {
			// haetae5
			for (int i = 0; i < @params.K; i++) {
				UnpackPolyEta(s1[i], sk, offset + i * polyEtaPackedBytes);
			}
			offset += @params.K * polyEtaPackedBytes;
		}
		// Copy the remaining 32‑byte key seed
		JavaSystem.Arraycopy(sk, offset, key, 0, HaetaeParameters.SeedBytes);
	}

	/// <summary>Renormalizes a fp96_76 number: carries from low limb to high limb.</summary>
	private static void Renormalize(long[] x) {
		x[1] += (x[0] >>> 48);
		x[0] &= (1L << 48) - 1;
	}

	/// <summary>64‑bit multiplication returning 128‑bit result in r[0] (low) and r[1] (high).</summary>
	private static void Sq64(long[] r, long a) {
		long al = a & 0xFFFFFFFFL;
		// low 32 bits
		long ah = a >>> 32;
		// high 32 bits (unsigned shift)
		// Low 64 bits of the product (a * a)
		r[0] = a * a;
		// Compute high 64 bits: 2 * ah * al + (al*al >> 32), then shift right by 32 and add ah*ah
		long alSqHigh = (al * al) >>> 32;
		// (al*al) >> 32 (unsigned)
		long cross = ah * al * 2;
		// 2 * ah * al (may overflow, but we handle as signed)
		long high = cross + alSqHigh;
		high = high >>> 32;
		// (cross + alSqHigh) >> 32 (unsigned)
		high += ah * ah;
		r[1] = high;
	}

	/// <summary>Multiply two 64‑bit values, 128‑bit result.</summary>
	private static void Mul64(long[] r, long b, long a) {
		long al = a & 0xFFFFFFFFL;
		// low 32 bits of a
		long ah = a >>> 32;
		// high 32 bits of a
		long bl = b & 0xFFFFFFFFL;
		// low 32 bits of b
		long bh = b >>> 32;
		// high 32 bits of b
		// Low 64 bits of the product
		r[0] = a * b;
		// Compute high part: (ah*bl + al*bh + (al*bl)>>32) >> 32  +  ah*bh
		long albl = al * bl;
		long albl_high = albl >>> 32;
		// (al * bl) >> 32
		long cross = ah * bl + al * bh + albl_high;
		// sum may overflow, but that's fine
		r[1] = (cross >>> 32) + (ah * bh);
	}

	/// <summary>Multiply two 48‑bit values, produce 96‑bit result with 48‑bit limbs.</summary>
	private static void Mul48(long[] r, long b, long a) {
		Mul64(r, b, a);
		r[1] <<= 16;
		r[1] ^= r[0] >>> 48;
		r[0] &= 0xFFFFFFFFFFFFL;
	}

	/// <summary>Signed multiply high: (a * b + 2^47) &gt;&gt; 48, with rounding.</summary>
	private static long Smulh48(long a, long b) {
		// Use 128-bit multiplication emulation
		long a_high = a >> 24;
		long a_low = a - (a_high << 24);
		long b_high = b >> 24;
		long b_low = b - (b_high << 24);
		long res = (a_low * b_low) >> 24;
		res += a_low * b_high + a_high * b_low + (1L << 23);
		// rounding
		res >>= 24;
		return res + a_high * b_high;
	}

	/// <summary>Approximate exp(x) for fixed‑point input x.</summary>
	private static long ApproxExp(long x) {
		long result = unchecked((long)0xFFFFFFFFFFF5A74AUL);
		// -0x0000B6C6340925AELL as signed
		result = ((Smulh48(result, x) + (1L << 2)) >> 3) + 0x0000B4BD4DF85227L;
		result = ((Smulh48(result, x) + (1L << 2)) >> 3) - 0x0000887F727491E2L;
		result = ((Smulh48(result, x) + (1L << 1)) >> 2) + 0x0000AAAA643C7E8DL;
		result = ((Smulh48(result, x) + (1L << 1)) >> 2) - 0x0000AAAAA98179E6L;
		result = ((Smulh48(result, x) + 1L) >> 1) + 0x0000FFFFFFFB2E7AL;
		result = ((Smulh48(result, x) + 1L) >> 1) - 0x0000FFFFFFFFF85FL;
		result = ((Smulh48(result, x))) + 0x0000FFFFFFFFFFFCL;
		return result;
	}

	/// <summary>Sample from a discrete Gaussian using CDT.</summary>
	private static long SampleGauss16(long rand16) {
		long r = 0;
		for (int i = 0; i < CDTLEN; i++) {
			r += ((CDT[i] - rand16) >> 63) & 1L;
		}
		return r;
	}

	/// <summary>Samples a Gaussian value and returns a rejection bit.</summary>
	/// <param name="r">output sampled value (modified via 1‑element array)</param>
	/// <param name="sqr">output squared value (fp96_76)</param>
	/// <param name="rand">17‑byte random array</param>
	/// <returns>1 if accepted, 0 if rejected</returns>
	public static long SampleGaussSigma76(long[] r, long[] sqr, byte[] rand, int pos) {
		// Extract random bits
		long rand_gauss16 = (rand[pos + 0] & 0xFFL) | ((rand[pos + 1] & 0xFFL) << 8);
		long rand_rej = (rand[pos + 2] & 0xFFL) | ((rand[pos + 3] & 0xFFL) << 8) | ((rand[pos + 4] & 0xFFL) << 16) | ((rand[pos + 5] & 0xFFL) << 24) | ((rand[pos + 6] & 0xFFL) << 32) | ((rand[pos + 7] & 0xFFL) << 40);
		long x = SampleGauss16(rand_gauss16);
		long[] y = new long[2];
		y[0] = (rand[pos + 8] & 0xFFL) | ((rand[pos + 9] & 0xFFL) << 8) | ((rand[pos + 10] & 0xFFL) << 16) | ((rand[pos + 11] & 0xFFL) << 24) | ((rand[pos + 12] & 0xFFL) << 32) | ((rand[pos + 13] & 0xFFL) << 40);
		y[1] = (rand[pos + 14] & 0xFFL) | ((rand[pos + 15] & 0xFFL) << 8) | ((rand[pos + 16] & 0xFFL) << 16) | (x << 24);
		// r := round y
		long sample = (y[0] >>> 15) ^ (y[1] << 33);
		sample += 1;
		sample >>>= 1;
		r[0] = sample;
		FixpointSquare(sqr, y);
		long exp_in = sqr[1] - ((x * x) << (68 - 48));
		exp_in <<= 20;
		exp_in |= sqr[0] >>> 28;
		exp_in += 1;
		exp_in >>>= 1;
		// Rejection logic
		long rand_rej_even = rand_rej ^ (rand_rej & 1L);
		// clear lowest bit
		long exp_val = ApproxExp(exp_in);
		long reject = ((rand_rej_even - exp_val) >> 63) & 1L;
		long clear = ((sample | -sample) >> 63) | rand_rej;
		return ((reject & clear) & 1L);
	}

	private static long SampleGauss(long[] r, int rOff, long[] sqsum, byte[] buf, int bufOffset, int bufLen, int len, int dontWriteLast) {
		int pos = bufOffset;
		int bytecnt = bufLen;
		long coefcnt = 0;
		while (coefcnt < len) {
			if (bytecnt < GAUSS_RAND_BYTES) {
				Renormalize(sqsum);
				return coefcnt;
			}
			long[] sampleHolder = new long[1];
			long[] sqr = new long[2];
			long accepted;
			// For the last coefficient when dontWriteLast is set, use a dummy holder
			if (dontWriteLast != 0 && coefcnt == len - 1) {
				accepted = SampleGaussSigma76(sampleHolder, sqr, buf, pos);
			}
			else {
				accepted = SampleGaussSigma76(sampleHolder, sqr, buf, pos);
				r[rOff + (int)coefcnt] = sampleHolder[0];
			}
			coefcnt += accepted;
			pos += GAUSS_RAND_BYTES;
			bytecnt -= GAUSS_RAND_BYTES;
			sqsum[0] += sqr[0] & -accepted;
			sqsum[1] += sqr[1] & -accepted;
		}
		Renormalize(sqsum);
		return len;
	}

	/// <summary>Samples a full polynomial of Gaussian values (length N).</summary>
	/// <param name="r">output array of sampled values (length N)</param>
	/// <param name="signs">output sign bytes (length N/8) – each bit indicates sign of corresponding coefficient</param>
	/// <param name="sqsum">output accumulated squared sum (fp96_76)</param>
	/// <param name="seed">64‑byte seed (CRH_BYTES)</param>
	/// <param name="nonce">16‑bit nonce</param>
	/// <param name="len">number of coefficients to sample (usually N)</param>
	public static void SampleGaussN(long[] r, int rOff, byte[] signs, int signsOff, long[] sqsum, byte[] seed, short nonce, int len) {
		// Initialize SHAKE‑256 stream
		ShakeDigest shake = new ShakeDigest(256);
		shake.BlockUpdate(seed, 0, HaetaeParameters.CrhBytes);
		shake.Update((byte)(nonce & 0xFF));
		shake.Update((byte)((nonce >> 8) & 0xFF));
		byte[] buf = new byte[POLY_HYPERBALL_NBLOCKS * SHAKE256_RATE];
		shake.Output(buf, 0, buf.Length);
		// Copy sign bytes (first len/8 bytes)
		int signBytesLen = len / 8;
		JavaSystem.Arraycopy(buf, 0, signs, signsOff, signBytesLen);
		int bytecnt = buf.Length - signBytesLen;
		long coefcnt = SampleGauss(r, rOff, sqsum, buf, signBytesLen, bytecnt, len, len % HaetaeParameters.N);
		int firstflag = 1;
		while (coefcnt < len) {
			int off = bytecnt % GAUSS_RAND_BYTES;
			// Move leftover bytes to beginning
			for (int i = 0; i < off; i++) {
				buf[i] = buf[bytecnt + signBytesLen * firstflag - off + i];
			}
			// Squeeze one more block
			shake.Output(buf, off, SHAKE256_RATE);
			bytecnt = SHAKE256_RATE + off;
			long added = SampleGauss(r, rOff + (int)coefcnt, sqsum, buf, 0, bytecnt, (int)(len - coefcnt), len % HaetaeParameters.N);
			coefcnt += added;
			firstflag = 0;
		}
	}

	/// <summary>Multiply‑accumulate: r += a * b (with 48‑bit limbs).</summary>
	internal static void Mulacc48(long[] r, long a, long b) {
		long[] tmp = new long[2];
		Mul48(tmp, a, b);
		r[0] += tmp[0];
		r[1] += tmp[1];
	}

	/// <summary>Square a 48‑bit value, produce 96‑bit result with 48‑bit limbs.</summary>
	internal static void Sq48(long[] r, long a) {
		Sq64(r, a);
		r[1] <<= 16;
		r[1] ^= r[0] >>> 48;
		r[0] &= MASK48;
	}

	/// <summary>Fixed‑point square: sqx = x * x.</summary>
	public static void FixpointSquare(long[] sqx, long[] x) {
		long[] tmp = new long[2];
		Sq48(sqx, x[0]);
		// shift right by 48, rounding (implicit)
		sqx[0] >>>= 48;
		sqx[0] += sqx[1];
		Mul48(tmp, x[0], x[1]);
		sqx[0] += tmp[0] << 1;
		sqx[1] = tmp[1] << 1;
		// shift right by 28, rounding
		sqx[0] >>>= 28;
		sqx[0] += (sqx[1] << 20) & MASK48;
		sqx[1] >>>= 28;
		Sq64(tmp, x[1]);
		sqx[0] += (tmp[0] << 20) & MASK48;
		sqx[1] += (tmp[0] >>> 28) + (tmp[1] << 36);
		Renormalize(sqx);
	}

	/// <summary>Fixed‑point multiplication: xy = x * y.</summary>
	public static void FixpointMul(long[] xy, long[] x, long[] y) {
		long[] tmp = new long[2];
		Mul48(xy, x[0], y[0]);
		// shift right by 48, rounding
		xy[0] = xy[1] + (((xy[0] >>> 47) + 1) >>> 1);
		Mul48(tmp, x[0], y[1]);
		xy[0] += tmp[0];
		xy[1] = tmp[1];
		Mulacc48(xy, x[1], y[0]);
		// shift right by 28, rounding
		xy[0] += 1L << 27;
		xy[0] >>>= 28;
		xy[0] += (xy[1] << 20) & MASK48;
		xy[1] >>>= 28;
		Mul64(tmp, x[1], y[1]);
		xy[0] += (tmp[0] << 20) & MASK48;
		xy[1] += (tmp[0] >>> 28) + (tmp[1] << 36);
		Renormalize(xy);
	}

	/// <summary>Fixed‑point addition: xy = x + y.</summary>
	public static void FixpointAdd(long[] xy, long[] x, long[] y) {
		xy[0] = x[0] + y[0];
		xy[1] = x[1] + y[1];
	}

	/// <summary>Fixed‑point subtraction: xminy = x - y.</summary>
	public static void FixpointSub(long[] xminy, long[] x, long[] y) {
		long[] yneg = new long[2];
		CopyCneg(yneg, y, 1);
		FixpointAdd(xminy, x, yneg);
	}

	/// <summary>Copy with conditional negation: y = (sign ? -x : x).</summary>
	private static void CopyCneg(long[] y, long[] x, int sign) {
		long mask = -(long)sign;
		y[0] = (mask & MASK48) ^ x[0];
		y[1] = mask ^ x[1];
		y[0] += sign;
		Renormalize(y);
	}

	/// <summary>In‑place conditional negation: x = (sign ? -x : x).</summary>
	private static void Cneg(long[] x, int sign) {
		long mask = -(long)sign;
		x[0] ^= mask & MASK48;
		x[1] ^= mask;
		x[0] += sign;
		Renormalize(x);
	}

	/// <summary>In‑place: x = 3/2 - x.</summary>
	private static void FixpointSubFromThreeHalves(long[] x) {
		Cneg(x, 1);
		x[1] += 3L << 27;
		// 3/2 in fp96_76 (left shift by 28 would be "3")
		Renormalize(x);
	}

	/// <summary>
	/// Multiply xy (signed) by y (unsigned) with conditional sign of y.
	/// xy = xy * y   where y may be negative (interpreted as signed).
	/// </summary>
	private static void FixpointUnsignedSignedMul(long[] xy, long[] y) {
		long[] x = new long[2];
		long[] z = new long[2];
		int sign = (int)(y[1] >> 63) & 1;
		CopyCneg(x, y, sign);
		FixpointMul(z, x, xy);
		CopyCneg(xy, z, sign);
	}

	/// <summary>Newton's method to compute 1/sqrt(xhalf).</summary>
	/// <param name="invsqrtx">output: 1/sqrt(xhalf)</param>
	/// <param name="xhalf">input: x/2 (positive)</param>
	public virtual void FixpointNewtonInvSqrt(long[] invsqrtx, long[] xhalf) {
		long[] tmp = new long[2];
		long[] tmp2 = new long[2];
		// First iteration: start_times_threehalves - start_cube * xhalf
		FixpointMul(tmp, xhalf, @params.StartCube);
		FixpointSub(invsqrtx, @params.StartTimesThreehalves, tmp);
		for (int i = 0; i < 6; i++) {
			FixpointSquare(tmp, invsqrtx);
			// tmp = y^2
			FixpointMul(tmp2, xhalf, tmp);
			// tmp2 = x/2 * y^2
			FixpointSubFromThreeHalves(tmp2);
			// tmp2 = 3/2 - x/2 * y^2
			FixpointUnsignedSignedMul(invsqrtx, tmp2);
			// y = y * (3/2 - x/2 * y^2)
		}
	}

	/// <summary>Rounds a fixed‑point number: (num + LN/2) &gt;&gt; LN_BITS.</summary>
	private int FixRound(int num) {
		return (num + @params.LnHalf) >> @params.LnBits;
	}

	/// <summary>Converts a polynomial in fixed‑point representation to a standard polynomial.</summary>
	/// <param name="a">output polynomial (length N)</param>
	/// <param name="b">input fixed‑point polynomial (length N)</param>
	public virtual void PolyfixRound(int[] a, int[] b) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			a[i] = FixRound(b[i]);
		}
	}

	/// <summary>Converts a vector of length L from fixed‑point to standard representation.</summary>
	/// <param name="a">output vector (L x N)</param>
	/// <param name="b">input fixed‑point vector (L x N)</param>
	public virtual void PolyfixveclRound(int[][] a, int[][] b) {
		for (int i = 0; i < @params.L; i++) {
			PolyfixRound(a[i], b[i]);
		}
	}

	/// <summary>Converts a vector of length K from fixed‑point to standard representation.</summary>
	/// <param name="a">output vector (K x N)</param>
	/// <param name="b">input fixed‑point vector (K x N)</param>
	public virtual void PolyfixveckRound(int[][] a, int[][] b) {
		for (int i = 0; i < @params.K; i++) {
			PolyfixRound(a[i], b[i]);
		}
	}

	/// <summary>Applies forward NTT to a polynomial vector of length L.</summary>
	/// <param name="x">vector of L polynomials (L x N)</param>
	public virtual void PolyveclNtt(int[][] x) {
		for (int i = 0; i < @params.L; i++) {
			PolyNtt(x[i]);
		}
	}

	/// <summary>
	/// Pointwise multiplication and accumulation for two vectors of length L.
	/// w = sum_{j=0}^{L-1} (u_j ∘ v_j)   (pointwise multiplication)
	/// </summary>
	/// <param name="w">output polynomial (length N)</param>
	/// <param name="u">first vector (L x N)</param>
	/// <param name="v">second vector (L x N)</param>
	private void PolyveclPointwiseAccMontgomery(int[] w, int[][] u, int[][] v) {
		PolyPointwiseMontgomery(w, u[0], v[0]);
		for (int j = 1; j < @params.L; j++) {
			PolyAccPointwiseMontgomery(w, u[j], v[j]);
		}
	}

	/// <summary>Matrix‑vector multiplication: t = mat * v  where mat is K x L, v is length L.</summary>
	/// <param name="t">output vector of length K (each polynomial of length N)</param>
	/// <param name="mat">matrix of size K x L (each entry is a polynomial)</param>
	/// <param name="v">input vector of length L</param>
	public virtual void PolymatklPointwiseMontgomery(int[][] t, int[][][] mat, int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			PolyveclPointwiseAccMontgomery(t[i], mat[i], v);
		}
	}

	/// <summary>Standard representative modulo 2Q: returns a value in [0, 2Q-1].</summary>
	public virtual int Freeze2q(int a) {
		long t = ((long)a * DQREC) >> 32;
		long r = a - t * HaetaeParameters.Dq;
		// -4Q < r < 4Q
		r += (r >> 31) & (HaetaeParameters.Dq * 2);
		// 0 <= r < 4Q
		r -= ~((r - HaetaeParameters.Dq) >> 31) & HaetaeParameters.Dq;
		// 0 <= r < 2Q
		return (int)r;
	}

	/// <summary>Applies freeze2q to a polynomial.</summary>
	public virtual void PolyFreeze2q(int[] a) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			a[i] = Freeze2q(a[i]);
		}
	}

	/// <summary>Applies freeze2q to a vector of length K.</summary>
	public virtual void PolyveckFreeze2q(int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			PolyFreeze2q(v[i]);
		}
	}

	// ---------- CRT Reconstruction ----------
	/// <summary>
	/// Reconstructs a coefficient from modulo Q and modulo 2 representations.
	/// w = u + Q if (u XOR v) is odd; else w = u.
	/// </summary>
	private void PolyFromcrt(int[] w, int[] u, int[] v) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			int xq = u[i];
			int x2 = v[i];
			w[i] = xq + (HaetaeParameters.Q & -(((xq ^ x2) & 1)));
		}
	}

	/// <summary>
	/// Reconstructs from modulo Q only (assuming the modulo 2 part is zero).
	/// w = u + Q if u is odd; else w = u.
	/// </summary>
	private void PolyFromcrt0(int[] w, int[] u) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			int xq = u[i];
			w[i] = xq + (HaetaeParameters.Q & -(xq & 1));
		}
	}

	/// <summary>
	/// Vector version: first polynomial uses polyFromcrt with v,
	/// the remaining use polyFromcrt0.
	/// </summary>
	public virtual void PolyveckPolyFromcrt(int[][] w, int[][] u, int[] v) {
		PolyFromcrt(w[0], u[0], v);
		for (int i = 1; i < @params.K; i++) {
			PolyFromcrt0(w[i], u[i]);
		}
	}

	// ---------- Hint Decomposition ----------
	/// <summary>
	/// Decomposes a coefficient r into its high bits (hint).
	/// highbits = (r + half_alpha) &gt;&gt; log_alpha, capped at max value.
	/// </summary>
	private int DecomposeHint(int r) {
		int hb = (r + @params.HalfAlphaHint) >> @params.LogAlphaHint;
		int maxHint = (HaetaeParameters.Dq - 2) / @params.AlphaHint;
		int edgecase = (maxHint - (hb + 1)) >> 31;
		hb -= maxHint & edgecase;
		return hb;
	}

	/// <summary>Computes hint high bits for a whole vector of length K.</summary>
	public virtual void PolyveckHighbitsHint(int[][] w, int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			int[] wi = w[i];
			int[] vi = v[i];
			for (int j = 0; j < HaetaeParameters.N; j++) {
				wi[j] = DecomposeHint(vi[j]);
			}
		}
	}

	// ---------- LSB Extraction ----------
	/// <summary>Extracts the least significant bit of each coefficient.</summary>
	public virtual void PolyLsb(int[] a0, int[] a) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			a0[i] = a[i] & 1;
		}
	}

	// ---------- Packing High Bits ----------
	/// <summary>
	/// Packs the high bits of a polynomial vector into bytes.
	/// Assumes high bits are in [0, 2^9-1] (for modes 2/3) or [0, 2^8-1] (for mode 5).
	/// </summary>
	public virtual void PackVecHighbits(byte[] buf, int offset, int[][] v) {
		int packedBytesPerPoly = HaetaeParameters.PolyHighbitsPackedBytes;
		for (int i = 0; i < @params.K; i++) {
			PackPolyHighbits(buf, offset + i * packedBytesPerPoly, v[i]);
		}
	}

	/// <summary>
	/// Packs the high bits of a single polynomial.
	/// Each coefficient is 9 bits (modes 2/3) or 8 bits (mode 5), packed tightly.
	/// </summary>
	private void PackPolyHighbits(byte[] buf, int offset, int[] a) {
		if (@params != HaetaeParameters.haetae5) {
			// Mode 5: 8 bits per coefficient -> simple
			for (int i = 0; i < HaetaeParameters.N; i++) {
				buf[offset + i] = (byte)(a[i] & 0xFF);
			}
		}
		else {
			// Modes 2 & 3: 9 bits per coefficient, 8 coefficients -> 9 bytes
			for (int i = 0; i < HaetaeParameters.N / 8; i++) {
				int @base = i * 8;
				int b0 = a[@base];
				int b1 = a[@base + 1];
				int b2 = a[@base + 2];
				int b3 = a[@base + 3];
				int b4 = a[@base + 4];
				int b5 = a[@base + 5];
				int b6 = a[@base + 6];
				int b7 = a[@base + 7];
				int outOffset = offset + 9 * i;
				buf[outOffset] = (byte)(b0 & 0xFF);
				buf[outOffset + 1] = (byte)(((b0 >> 8) & 0x01) | ((b1 & 0x7F) << 1));
				buf[outOffset + 2] = (byte)(((b1 >> 7) & 0x03) | ((b2 & 0x3F) << 2));
				buf[outOffset + 3] = (byte)(((b2 >> 6) & 0x07) | ((b3 & 0x1F) << 3));
				buf[outOffset + 4] = (byte)(((b3 >> 5) & 0x0F) | ((b4 & 0x0F) << 4));
				buf[outOffset + 5] = (byte)(((b4 >> 4) & 0x1F) | ((b5 & 0x07) << 5));
				buf[outOffset + 6] = (byte)(((b5 >> 3) & 0x3F) | ((b6 & 0x03) << 6));
				buf[outOffset + 7] = (byte)(((b6 >> 2) & 0x7F) | ((b7 & 0x01) << 7));
				buf[outOffset + 8] = (byte)((b7 >> 1) & 0xFF);
			}
		}
	}

	// ---------- Packing LSBs ----------
	/// <summary>Packs the LSB of each coefficient into bytes (1 bit per coefficient).</summary>
	public virtual void PackPolyLsb(byte[] buf, int offset, int[] a) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			if ((i % 8) == 0) {
				buf[offset + i / 8] = 0;
			}
			buf[offset + i / 8] = unchecked((byte)(buf[offset + i / 8] | ((a[i] & 1) << (i % 8))));
		}
	}

	/// <summary>
	/// Complex number with 32‑bit fixed‑point real and imaginary parts
	/// (16 fractional bits).
	/// </summary>
	public partial class ComplexFp32_16 {
		public int real;

		public int imag;

		public ComplexFp32_16() {
			this.real = 0;
			this.imag = 0;
		}

		public ComplexFp32_16(int real, int imag) {
			this.real = real;
			this.imag = imag;
		}
	}

	// ---------- Challenge Generation ----------
	/// <summary>Generates the challenge polynomial c from the high bits and LSB of w1, and message mu.</summary>
	/// <param name="c">output challenge polynomial (length N)</param>
	/// <param name="highbitsLsb">packed high bits and LSB (length = POLYVECK_HIGHBITS_PACKEDBYTES + POLYC_PACKEDBYTES)</param>
	/// <param name="mu">message hash (SEED_BYTES)</param>
	public virtual void PolyChallenge(int[] c, byte[] highbitsLsb, byte[] mu) {
		if (@params == HaetaeParameters.haetae2 || @params == HaetaeParameters.haetae3) {
			// Modes 2 & 3: generate a sparse polynomial with exactly TAU ones
			ShakeDigest shake = new ShakeDigest(256);
			shake.BlockUpdate(highbitsLsb, 0, highbitsLsb.Length);
			shake.BlockUpdate(mu, 0, HaetaeParameters.SeedBytes);
			byte[] buf = new byte[SHAKE256_RATE];
			shake.Output(buf, 0, SHAKE256_RATE);
			int pos = 0;
			// Initialize c to zeros
			for (int i = 0; i < HaetaeParameters.N; i++) {
				c[i] = 0;
			}
			for (int i = HaetaeParameters.N - @params.Tau; i < HaetaeParameters.N; i++) {
				int b;
				do {
					if (pos >= SHAKE256_RATE) {
						shake.Output(buf, 0, SHAKE256_RATE);
						pos = 0;
					}
					b = buf[pos++] & 0xFF;
				} while (b > i);
				c[i] = c[b];
				c[b] = 1;
			}
		}
		else {
			// haetae5
			// Mode 5: generate a 256-bit string with exactly TAU ones (TAU = 128)
			ShakeDigest shake = new ShakeDigest(256);
			shake.BlockUpdate(highbitsLsb, 0, highbitsLsb.Length);
			shake.BlockUpdate(mu, 0, HaetaeParameters.SeedBytes);
			byte[] buf = new byte[32];
			shake.OutputFinal(buf, 0, 32);
			int hwt = 0;
			for (int i = 0; i < 32; i++) {
				hwt += HammingWeight8((sbyte)buf[i]);
			}
			int cond = 128 - hwt;
			int mask = 0xFF & (cond >> 8);
			// 0xFF if cond < 0, else 0
			int w0 = -(buf[0] & 1);
			// -1 if LSB set, else 0
			// Branchless select: mask = (cond != 0) ? mask : w0
			// condNonZero is -1 if cond != 0 (any bit set), else 0.
			int condNonZero = -((cond | -cond) >>> 31);
			mask = w0 ^ (condNonZero & (mask ^ w0));
			for (int i = 0; i < 32; i++) {
				int b = ((sbyte)buf[i] ^ mask) & 0xFF;
				buf[i] = (byte)b;
				c[8 * i] = (b) & 1;
				c[8 * i + 1] = (b >> 1) & 1;
				c[8 * i + 2] = (b >> 2) & 1;
				c[8 * i + 3] = (b >> 3) & 1;
				c[8 * i + 4] = (b >> 4) & 1;
				c[8 * i + 5] = (b >> 5) & 1;
				c[8 * i + 6] = (b >> 6) & 1;
				c[8 * i + 7] = (b >> 7) & 1;
			}
		}
	}

	/// <summary>Hamming weight (population count) of an 8‑bit integer.</summary>
	private static int HammingWeight8(int x) {
		x = (x & 0x55) + ((x >> 1) & 0x55);
		x = (x & 0x33) + ((x >> 2) & 0x33);
		x = (x & 0x0F) + ((x >> 4) & 0x0F);
		return x;
	}

	// ---------- Vector Pointwise Multiplication with a Single Polynomial ----------
	/// <summary>
	/// Pointwise multiplication of each polynomial in vector u (length K) by polynomial v.
	/// Result stored in w.
	/// </summary>
	public virtual void PolyveckPolyPointwiseMontgomery(int[][] w, int[][] u, int[] v) {
		for (int i = 0; i < @params.K; i++) {
			PolyPointwiseMontgomery(w[i], u[i], v);
		}
	}

	/// <summary>
	/// Conditionally negates a vector of length L.
	/// If b == 0, coefficients unchanged; if b == 1, coefficients are negated.
	/// </summary>
	/// <param name="v">vector to modify (L x N)</param>
	/// <param name="b">condition byte (0 or 1)</param>
	public virtual void PolyveclCneg(int[][] v, int b) {
		int factor = 1 - 2 * b;
		// 1 if b==0, -1 if b==1
		for (int i = 0; i < @params.L; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				v[i][j] *= factor;
			}
		}
	}

	/// <summary>Conditionally negates a vector of length K.</summary>
	public virtual void PolyveckCneg(int[][] v, int b) {
		int factor = 1 - 2 * b;
		for (int i = 0; i < @params.K; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				v[i][j] *= factor;
			}
		}
	}

	/// <summary>
	/// Adds a regular polynomial (scaled by LN) to a fixed‑point polynomial.
	/// c[i] = a[i] + LN * b[i]
	/// </summary>
	/// <param name="c">output fixed‑point polynomial</param>
	/// <param name="a">input fixed‑point polynomial</param>
	/// <param name="b">input regular polynomial</param>
	private void PolyfixAdd(int[] c, int[] a, int[] b) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			c[i] = a[i] + @params.Ln * b[i];
		}
	}

	/// <summary>Vector version for length L.</summary>
	public virtual void PolyfixveclAdd(int[][] w, int[][] u, int[][] v) {
		for (int i = 0; i < @params.L; i++) {
			PolyfixAdd(w[i], u[i], v[i]);
		}
	}

	/// <summary>Vector version for length K.</summary>
	public virtual void PolyfixveckAdd(int[][] w, int[][] u, int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			PolyfixAdd(w[i], u[i], v[i]);
		}
	}

	public virtual long PolyfixveclkSqnorm2(int[][] a, int[][] b) {
		long ret = 0;
		for (int i = 0; i < @params.L; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				long coeff = a[i][j];
				ret += coeff * coeff;
			}
		}
		for (int i = 0; i < @params.K; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				long coeff = b[i][j];
				ret += coeff * coeff;
			}
		}
		return ret;
	}

	/// <summary>
	/// Doubles each element of a fixed‑point vector of length L.
	/// b = 2 * a
	/// </summary>
	public virtual void PolyfixveclDouble(int[][] b, int[][] a) {
		for (int i = 0; i < @params.L; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				b[i][j] = 2 * a[i][j];
			}
		}
	}

	/// <summary>Doubles each element of a fixed‑point vector of length K.</summary>
	public virtual void PolyfixveckDouble(int[][] b, int[][] a) {
		for (int i = 0; i < @params.K; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				b[i][j] = 2 * a[i][j];
			}
		}
	}

	/// <summary>Subtracts two fixed‑point polynomials: c = a - b.</summary>
	private void PolyfixfixSub(int[] c, int[] a, int[] b) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			c[i] = a[i] - b[i];
		}
	}

	/// <summary>Subtracts two fixed‑point vectors of length L: w = u - v.</summary>
	public virtual void PolyfixfixveclSub(int[][] w, int[][] u, int[][] v) {
		for (int i = 0; i < @params.L; i++) {
			PolyfixfixSub(w[i], u[i], v[i]);
		}
	}

	/// <summary>Subtracts two fixed‑point vectors of length K: w = u - v.</summary>
	public virtual void PolyfixfixveckSub(int[][] w, int[][] u, int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			PolyfixfixSub(w[i], u[i], v[i]);
		}
	}

	/// <summary>
	/// Conditionally adds the maximum hint value to negative coefficients.
	/// This ensures that high‑bits are non‑negative.
	/// h.coeffs += (h.coeffs &lt; 0) ? ((DQ-2)/ALPHA_HINT) : 0
	/// </summary>
	public virtual void PolyveckCaddDQ2ALPHA(int[][] h) {
		int maxHint = (HaetaeParameters.Dq - 2) / @params.AlphaHint;
		for (int i = 0; i < @params.K; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				int coeff = h[i][j];
				// (coeff >> 31) is -1 if negative, 0 otherwise
				h[i][j] = coeff + ((coeff >> 31) & maxHint);
			}
		}
	}

	// ---------- Decomposition for z1 ----------
	// z1 decompose uses alpha=256: lowbits = r mod 256 centred to [-128, 127];
	// highbits = round(r/256). Inlined into polyLowbits / polyHighbits.
	/// <summary>Extracts the low bits of a polynomial (z1 part).</summary>
	public virtual void PolyLowbits(int[] a1, int[] a) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			int lb = a[i] & 0xFF;
			int center = (128 - (lb + 1)) >> 31;
			a1[i] = lb - (256 & center);
		}
	}

	/// <summary>Extracts the low bits of a vector of length L.</summary>
	public virtual void PolyveclLowbits(int[][] v1, int[][] v) {
		for (int i = 0; i < @params.L; i++) {
			PolyLowbits(v1[i], v[i]);
		}
	}

	/// <summary>Extracts the high bits of a polynomial (z1 part).</summary>
	public virtual void PolyHighbits(int[] a2, int[] a) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			a2[i] = (a[i] + 128) >> 8;
		}
	}

	/// <summary>Extracts the high bits of a vector of length L.</summary>
	public virtual void PolyveclHighbits(int[][] v2, int[][] v) {
		for (int i = 0; i < @params.L; i++) {
			PolyHighbits(v2[i], v[i]);
		}
	}

	// ---------- Signature Packing ----------
	/// <summary>Packs the signature into the output byte array.</summary>
	/// <param name="sig">output signature (length CRYPTO_BYTES)</param>
	/// <param name="c">challenge polynomial (coefficients in {0,1})</param>
	/// <param name="lowbitsZ1">low bits of z1 (L x N)</param>
	/// <param name="highbitsZ1">high bits of z1 (L x N)</param>
	/// <param name="h">hint vector (K x N)</param>
	/// <returns>0 on success, 1 if encoding fails</returns>
	public virtual int PackSig(byte[] sig, int[] c, int[][] lowbitsZ1, int[][] highbitsZ1, int[][] h) {
		int offset = 0;
		// 1. Pack challenge c (N bits -> N/8 bytes). Branchless: c[i] in {-1, 0, +1},
		// so ((c[i] | -c[i]) >>> 31) is 1 iff c[i] != 0, else 0.
		for (int i = 0; i < HaetaeParameters.N; i++) {
			int ci = c[i];
			int nonzero = (ci | -ci) >>> 31;
			sig[offset + i / 8] |= (byte)(nonzero << (i % 8));
		}
		offset += HaetaeParameters.N / 8;
		// 2. Pack lowbits of z1 (L * N bytes) – each coefficient is exactly one byte (since lowbits in [-128,127] fits in signed byte)
		for (int i = 0; i < @params.L; i++) {
			PolyDecomposedPack(sig, offset + HaetaeParameters.N * i, lowbitsZ1[i]);
		}
		offset += @params.L * HaetaeParameters.N;
		// 3. Encode highbits_z1 and h using custom compression
		byte[] encodedHbZ1 = new byte[HaetaeParameters.N * @params.L];
		// max possible size
		byte[] encodedH = new byte[HaetaeParameters.N * @params.K];
		int sizeEncHbZ1 = EncodeHbZ1(encodedHbZ1, highbitsZ1);
		int sizeEncH = EncodeH(encodedH, h);
		if (sizeEncH == 0 || sizeEncHbZ1 == 0) {
			return 1;
			// encoding failed
		}
		// Check that size offsets are within one byte
		if (sizeEncH < @params.BaseEncH || sizeEncHbZ1 < @params.BaseEncHbZ1 || sizeEncH > @params.BaseEncH + 255 || sizeEncHbZ1 > @params.BaseEncHbZ1 + 255) {
			return 1;
		}
		int offsetEncHbZ1 = sizeEncHbZ1 - @params.BaseEncHbZ1;
		int offsetEncH = sizeEncH - @params.BaseEncH;
		// Check total size
		if (HaetaeParameters.SeedBytes + @params.L * HaetaeParameters.N + 2 + sizeEncHbZ1 + sizeEncH > @params.CryptoBytes) {
			return 1;
		}
		sig[offset] = (byte)offsetEncHbZ1;
		sig[offset + 1] = (byte)offsetEncH;
		offset += 2;
		JavaSystem.Arraycopy(encodedHbZ1, 0, sig, offset, sizeEncHbZ1);
		offset += sizeEncHbZ1;
		JavaSystem.Arraycopy(encodedH, 0, sig, offset, sizeEncH);
		return 0;
	}

	/// <summary>
	/// Packs a polynomial of decomposed low bits (each coefficient fits in a byte).
	/// Assumes coefficients are already in the range [-128, 127] and just casts to byte.
	/// </summary>
	private void PolyDecomposedPack(byte[] @out, int outOff, int[] a) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			@out[outOff + i] = (byte)a[i];
		}
	}

	/// <summary>Initializes the rANS state.</summary>
	private static int RansEncInit() {
		return RANS_BYTE_L;
	}

	/// <summary>Encodes a single symbol.</summary>
	/// <param name="r">current rANS state (modified in place via array)</param>
	/// <param name="ptr">pointer to current output position (wrapped in an array of byte[])</param>
	/// <param name="sym">symbol descriptor</param>
	private static int RansEncPutSymbol(int[] r, byte[] ptr, int ptrOff, RansEncSymbol sym) {
		int x = r[0];
		int x_max = sym.x_max;
		if (x >= x_max) {
			do {
				ptr[--ptrOff] = (byte)(x & 0xFF);
				x >>>= 8;
			} while (x >= x_max);
		}
		// x = C(s,x)
		long product = ((x & 0xFFFFFFFFL) * (sym.rcp_freq & 0xFFFFFFFFL)) >>> 32;
		int q = (int)(product >>> sym.rcp_shift);
		r[0] = x + sym.bias + q * sym.cmpl_freq;
		return ptrOff;
	}

	/// <summary>Flushes the remaining rANS state to output (4 bytes, little‑endian).</summary>
	private static int RansEncFlush(int[] state, byte[] ptr, int ptrOff) {
		int x = state[0];
		ptrOff -= 4;
		ptr[ptrOff] = (byte)x;
		ptr[ptrOff + 1] = (byte)(x >>> 8);
		ptr[ptrOff + 2] = (byte)(x >>> 16);
		ptr[ptrOff + 3] = (byte)(x >>> 24);
		return ptrOff;
	}

	/// <summary>Instance version using HAETAEParameters.</summary>
	/// <remarks>
	/// Constant-time note (matches reference C, not regressed): the rANS
	/// encoder is inherently variable-time — <c>ransEncPutSymbol</c>'s
	/// normalisation do-while loop iterates a data-dependent number of times,
	/// and the symbol-table lookup <c>params.getEsyms_h()[s]</c> indexes by a
	/// secret-derived hint coefficient (L3 leak via cache-line side channel).
	/// The early-return at the out-of-range check is a validity check that
	/// triggers a rejection-sampling retry; it leaks "this attempt failed",
	/// which is also leaked by the surrounding loop iteration count. The hint
	/// coefficients themselves are fully recoverable from a released signature,
	/// so the cache-timing leak is information-equivalent to the signature.
	/// Making this routine fully L3 would require constant-time table read
	/// (mask-and-fold over all 256 entries) and an unconditional full traversal
	/// — both substantial perf costs not in the reference C either.
	/// </remarks>
	public virtual int EncodeH(byte[] buf, int[][] h) {
		int sizeH = HaetaeParameters.N * @params.K;
		byte[] encoding = new byte[sizeH];
		// upper bound
		int[] state = new int[1];
		int ptr = encoding.Length;
		state[0] = RansEncInit();
		for (int i = sizeH; i > 0; i--) {
			int idx = i - 1;
			int polyIdx = idx / HaetaeParameters.N;
			int coeffIdx = idx % HaetaeParameters.N;
			int tmp = h[polyIdx][coeffIdx];
			// Check for out‑of‑range values
			if (H_CUT < tmp && tmp <= H_CUT + @params.Offset_h) {
				return 0;
			}
			// Map to dense symbol index (branchless: subtract offset iff tmp > H_CUT+offset_h)
			// diff = (H_CUT + offset_h) - tmp;  sign bit set (-1) iff tmp > H_CUT+offset_h.
			int diff = (H_CUT + @params.Offset_h) - tmp;
			int over = diff >> 31;
			tmp -= over & @params.Offset_h;
			int s = tmp;
			// s is in 0..255 for valid inputs
			ptr = RansEncPutSymbol(state, encoding, ptr, @params.Esyms_h[s]);
			if (ptr < 4) {
				return 0;
				// safety
			}
		}
		ptr = RansEncFlush(state, encoding, ptr);
		int sizeEncoded = encoding.Length - ptr;
		JavaSystem.Arraycopy(encoding, ptr, buf, 0, sizeEncoded);
		return sizeEncoded;
	}

	/// <summary>Encodes the high‑bits of z1 (size L×N).</summary>
	/// <remarks>
	/// Constant-time note: same caveats as <see cref="HaetaeEngine.EncodeH"/> — the rANS
	/// encoder and <c>getEsyms_hb_z1()[s]</c> table lookup are inherently
	/// variable-time / L3-leaking, matching the reference C implementation. The
	/// encoded hbZ1 coefficients are fully recoverable from a released
	/// signature, so the cache-timing leak is information-equivalent to the
	/// eventual signature output.
	/// </remarks>
	public virtual int EncodeHbZ1(byte[] buf, int[][] hbZ1) {
		int sizeHbZ1 = HaetaeParameters.N * @params.L;
		byte[] encoding = new byte[sizeHbZ1];
		int[] state = new int[1];
		int ptr = encoding.Length;
		state[0] = RansEncInit();
		for (int i = sizeHbZ1; i > 0; i--) {
			int idx = i - 1;
			int polyIdx = idx / HaetaeParameters.N;
			int coeffIdx = idx % HaetaeParameters.N;
			int tmp = hbZ1[polyIdx][coeffIdx] + @params.Offset_hb_z1;
			if (tmp < 0 || @params.M_hb_z1 <= tmp) {
				return 0;
			}
			int s = tmp;
			ptr = RansEncPutSymbol(state, encoding, ptr, @params.Esyms_hb_z1[s]);
			if (ptr < 4) {
				return 0;
			}
		}
		ptr = RansEncFlush(state, encoding, ptr);
		int sizeEncoded = encoding.Length - ptr;
		JavaSystem.Arraycopy(encoding, ptr, buf, 0, sizeEncoded);
		return sizeEncoded;
	}

	/// <summary>Multiplies an fp96_76 by a uint64_t scalar and stores the high part (shifted right by 28).</summary>
	private void FixpointMulHigh(long[] xy, long[] x, long y) {
		long[] tmp = new long[2];
		Mul48(xy, x[0], y);
		Mul48(tmp, x[1], y);
		xy[1] += tmp[0];
		// Shift right by 28 with rounding
		xy[0] += 1L << 27;
		xy[0] >>>= 28;
		xy[0] += (xy[1] << 20) & MASK48;
		xy[1] >>>= 28;
		xy[1] += tmp[1] << 20;
		Renormalize(xy);
	}

	/// <summary>
	/// Computes (sample * sqsum + 2^12) &gt;&gt; 13, with sign applied.
	/// This matches the C function fixpoint_mul_rnd13.
	/// </summary>
	public static int FixpointMulRnd13(long x, long[] y, int sign) {
		// Convert x to fp96_76 format: effectively x * 2^16
		long[] xx = new long[2];
		xx[1] = x >>> 32;
		// high 32 bits
		xx[0] = (x & 0xFFFFFFFFL) << 16;
		// low 32 bits shifted left by 16
		long[] tmp = new long[2];
		FixpointMul(tmp, xx, y);
		// Round: (tmp.high + 2^14) >> 15
		long res = (tmp[1] + (1L << 14)) >> 15;
		// Apply sign: (1 - 2*sign) * res
		return (int)((1L - 2L * sign) * res);
	}

	public virtual short PolyfixveclkSampleHyperball(int[][] y1, int[][] y2, byte[] b, byte[] seed, short nonce) {
		short ni = nonce;
		int totalPolys = @params.L + @params.K;
		long[] samples = new long[HaetaeParameters.N * totalPolys];
		byte[] signs = new byte[(HaetaeParameters.N * totalPolys) / 8];
		long[] sqsum = new long[2];
		long[] invsqrt = new long[2];
		long b0SqLn2 = ((long)(@params.B0 * @params.B0)) * @params.Ln * @params.Ln;
		do {
			// Reset squared sum
			sqsum[0] = 0;
			sqsum[1] = 0;
			// Sample first two polynomials with N+1 coefficients
			SampleGaussN(samples, 0, signs, 0, sqsum, seed, ni++, HaetaeParameters.N + 1);
			SampleGaussN(samples, HaetaeParameters.N, signs, HaetaeParameters.N / 8, sqsum, seed, ni++, HaetaeParameters.N + 1);
			// Sample the remaining polynomials (with N coefficients)
			for (int i = 2; i < totalPolys; i++) {
				SampleGaussN(samples, HaetaeParameters.N * i, signs, (HaetaeParameters.N / 8) * i, sqsum, seed, ni++, HaetaeParameters.N);
			}
			// Divide sqsum by 2 (with rounding)
			sqsum[0] += 1;
			sqsum[0] >>>= 1;
			sqsum[0] += (sqsum[1] & 1L) << 47;
			sqsum[1] >>>= 1;
			sqsum[1] += sqsum[0] >>> 48;
			sqsum[0] &= MASK48;
			// invsqrt = 1 / sqrt(sqsum)
			FixpointNewtonInvSqrt(invsqrt, sqsum);
			// sqsum = invsqrt * scale   (scale = (B0 * LN + SQNM/2) << (28-13))
			long scaleRaw = (long)(@params.B0 * @params.Ln + @params.Sqnm / 2.0);
			long scale = scaleRaw << (28 - @params.LnBits);
			FixpointMulHigh(sqsum, invsqrt, scale);
			// Fill y1 (L polynomials)
			for (int i = 0; i < @params.L; i++) {
				for (int j = 0; j < HaetaeParameters.N; j++) {
					int idx = i * HaetaeParameters.N + j;
					long sample = samples[idx];
					int signBit = ((sbyte)signs[idx / 8] >> (idx % 8)) & 1;
					y1[i][j] = FixpointMulRnd13(sample, sqsum, signBit);
				}
			}
			// Fill y2 (K polynomials)
			for (int i = 0; i < @params.K; i++) {
				for (int j = 0; j < HaetaeParameters.N; j++) {
					int idx = (@params.L + i) * HaetaeParameters.N + j;
					long sample = samples[idx];
					int signBit = ((sbyte)signs[idx / 8] >> (idx % 8)) & 1;
					y2[i][j] = FixpointMulRnd13(sample, sqsum, signBit);
				}
			}
		} while (PolyfixveclkSqnorm2(y1, y2) > b0SqLn2);
		// Generate the extra byte b using SHAKE‑256
		ShakeDigest shake = new ShakeDigest(256);
		shake.BlockUpdate(seed, 0, HaetaeParameters.CrhBytes);
		shake.Update((byte)(ni & 0xFF));
		shake.Update((byte)((ni >> 8) & 0xFF));
		byte[] @out = new byte[1];
		shake.OutputFinal(@out, 0, 1);
		b[0] = @out[0];
		return ni;
	}

	/// <summary>Generates a HAETAE signature.</summary>
	/// <param name="sig">output signature byte array (length at least CRYPTO_BYTES)</param>
	/// <param name="m">message to sign</param>
	/// <param name="pre">pre‑hash context (can be empty)</param>
	/// <param name="rnd">random seed (SEED_BYTES)</param>
	/// <param name="sk">secret key (CRYPTO_SECRETKEYBYTES)</param>
	/// <returns>the signature length (CRYPTO_BYTES) on success, 0 on failure</returns>
	public virtual int CryptoSignSignatureInternal(byte[] sig, byte[] m, byte[] pre, byte[] rnd, byte[] sk) {
		// Buffers
		byte[] buf = new byte[@params.PolyveckHighbitsPackedBytes + HaetaeParameters.PolycPackedBytes];
		byte[] seedbuf = new byte[HaetaeParameters.CrhBytes];
		byte[] key = new byte[HaetaeParameters.SeedBytes];
		byte[] mu = new byte[HaetaeParameters.CrhBytes];
		byte[] b = new byte[1];
		short counter = 0;
		// Secret vectors
		int[][][] A1 = Arrays.New<int>(@params.K, @params.L, HaetaeParameters.N);
		int[][] s1 = Arrays.New<int>(@params.M, HaetaeParameters.N);
		int[][] s2 = Arrays.New<int>(@params.K, HaetaeParameters.N);
		// Unpack secret key
		UnpackSk(A1, s1, s2, key, sk);
		// Compute mu = H(pk, pre, m)
		ShakeDigest shake = new ShakeDigest(256);
		shake.BlockUpdate(sk, 0, @params.PublicKeyBytes);
		if (pre != null) {
			shake.BlockUpdate(pre, 0, pre.Length);
		}
		shake.BlockUpdate(m, 0, m.Length);
		shake.OutputFinal(mu, 0, HaetaeParameters.CrhBytes);
		// seedbuf = H(key, rnd, mu)
		shake.Reset();
		shake.BlockUpdate(key, 0, HaetaeParameters.SeedBytes);
		shake.BlockUpdate(rnd, 0, HaetaeParameters.SeedBytes);
		shake.BlockUpdate(mu, 0, HaetaeParameters.CrhBytes);
		shake.OutputFinal(seedbuf, 0, HaetaeParameters.CrhBytes);
		// NTT of secret vectors
		PolyvecmNtt(s1);
		PolyveckNtt(s2);
		// Temporary arrays for the rejection loop
		int[][] y1 = Arrays.New<int>(@params.L, HaetaeParameters.N);
		int[][] y2 = Arrays.New<int>(@params.K, HaetaeParameters.N);
		int[][] z1 = Arrays.New<int>(@params.L, HaetaeParameters.N);
		int[][] z2 = Arrays.New<int>(@params.K, HaetaeParameters.N);
		int[][] z1rnd = Arrays.New<int>(@params.L, HaetaeParameters.N);
		int[][] z2rnd = Arrays.New<int>(@params.K, HaetaeParameters.N);
		int[][] Ay = Arrays.New<int>(@params.K, HaetaeParameters.N);
		int[][] highbits = Arrays.New<int>(@params.K, HaetaeParameters.N);
		int[] lsb = new int[HaetaeParameters.N];
		int[] c = new int[HaetaeParameters.N];
		int[] chat = new int[HaetaeParameters.N];
		int[][] cs1 = Arrays.New<int>(@params.L, HaetaeParameters.N);
		int[][] cs2 = Arrays.New<int>(@params.K, HaetaeParameters.N);
		int[][] h = Arrays.New<int>(@params.K, HaetaeParameters.N);
		int[][] lb_z1 = Arrays.New<int>(@params.L, HaetaeParameters.N);
		int[][] hb_z1 = Arrays.New<int>(@params.L, HaetaeParameters.N);
		long reject1;
		long reject2;
		long b0SqLn2 = ((long)(@params.B0 * @params.B0)) * @params.Ln * @params.Ln;
		long b1SqLn2 = ((long)(@params.B1 * @params.B1)) * @params.Ln * @params.Ln;
		while (true) {
			// 1. Sample y1, y2 and b from hyperball
			counter = PolyfixveclkSampleHyperball(y1, y2, b, seedbuf, counter);
			// 2. Round y1 and y2
			PolyfixveclRound(z1rnd, y1);
			PolyfixveckRound(z2rnd, y2);
			// 3. Compute Ay = A1 * NTT(z1rnd) + 2 * z2rnd (mod Q)
			int[] z1rnd0 = (int[])((int[])z1rnd[0].Clone());
			PolyveclNtt(z1rnd);
			PolymatklPointwiseMontgomery(Ay, A1, z1rnd);
			PolyveckInvnttTomont(Ay);
			PolyveckDouble(z2rnd);
			PolyveckAdd(Ay, Ay, z2rnd);
			// 4. Recover mod 2Q
			PolyveckPolyFromcrt(Ay, Ay, z1rnd0);
			PolyveckFreeze2q(Ay);
			// 5. HighBits of Ay
			PolyveckHighbitsHint(highbits, Ay);
			// 6. LSB of z1rnd0
			PolyLsb(lsb, z1rnd0);
			// 7. Pack highbits and LSB
			PackVecHighbits(buf, 0, highbits);
			PackPolyLsb(buf, @params.PolyveckHighbitsPackedBytes, lsb);
			// 8. Generate challenge c
			PolyChallenge(c, buf, mu);
			// 9. Compute cs = c * s
			cs1[0] = (int[])((int[])c.Clone());
			chat = (int[])((int[])c.Clone());
			PolyNtt(chat);
			for (int i = 1; i < @params.L; i++) {
				PolyPointwiseMontgomery(cs1[i], chat, s1[i - 1]);
				PolyInvnttTomont(cs1[i]);
			}
			PolyveckPolyPointwiseMontgomery(cs2, s2, chat);
			PolyveckInvnttTomont(cs2);
			// 10. z = y + (-1)^b * cs
			PolyveclCneg(cs1, b[0] & 1);
			PolyveckCneg(cs2, b[0] & 1);
			PolyfixveclAdd(z1, y1, cs1);
			PolyfixveckAdd(z2, y2, cs2);
			// 11. Rejection checks
			long normZ = PolyfixveclkSqnorm2(z1, z2);
			reject1 = (b1SqLn2 - normZ) >>> 63;
			reject1 &= 1;
			int[][] z1tmp = Arrays.New<int>(@params.L, HaetaeParameters.N);
			int[][] z2tmp = Arrays.New<int>(@params.K, HaetaeParameters.N);
			PolyfixveclDouble(z1tmp, z1);
			PolyfixveckDouble(z2tmp, z2);
			PolyfixfixveclSub(z1tmp, z1tmp, y1);
			PolyfixfixveckSub(z2tmp, z2tmp, y2);
			long norm2z_y = PolyfixveclkSqnorm2(z1tmp, z2tmp);
			reject2 = (norm2z_y - b0SqLn2) >>> 63;
			reject2 &= 1;
			reject2 &= (b[0] & 0x02) >>> 1;
			if ((reject1 | reject2) != 0) {
				continue;
			}
			// 12. Make hint
			PolyfixveclRound(z1rnd, z1);
			PolyfixveckRound(z2rnd, z2);
			PolyveckDouble(z2rnd);
			int[][] htmp = Arrays.New<int>(@params.K, HaetaeParameters.N);
			PolyveckSub(htmp, Ay, z2rnd);
			PolyveckFreeze2q(htmp);
			PolyveckHighbitsHint(htmp, htmp);
			PolyveckSub(h, highbits, htmp);
			PolyveckCaddDQ2ALPHA(h);
			// 13. Decompose z1rnd and pack signature
			PolyveclLowbits(lb_z1, z1rnd);
			PolyveclHighbits(hb_z1, z1rnd);
			// Reset sig buffer before each packSig attempt (it ORs the
			// challenge bits and the previous attempt's bytes would linger).
			Arrays.Fill(sig, unchecked((byte)(0)));
			if (PackSig(sig, c, lb_z1, hb_z1, h) == 0) {
				return @params.CryptoBytes;
			}
			// Packing failed (signature too big); retry with new sample.
		}
	}

	/// <summary>
	/// Unpacks a decomposed polynomial from a byte array.
	/// Each coefficient is stored as a single signed byte.
	/// </summary>
	/// <param name="a">output polynomial (length N)</param>
	/// <param name="buf">input byte array</param>
	/// <param name="off">offset in buf where the polynomial begins</param>
	public virtual void PolyDecomposedUnpack(int[] a, byte[] buf, int off) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			a[i] = (sbyte)buf[off + i];
			// sign extension automatically happens when byte is promoted to int
		}
	}

	/// <summary>Initializes the rANS decoder by reading the first 4 bytes of the input.</summary>
	/// <param name="state">output state (element 0 set to the read value)</param>
	/// <param name="ptr">pointer to input position (wrapped in 1‑element array)</param>
	/// <param name="buf">input byte array</param>
	/// <returns>0 on success, 1 if initial state is out of range</returns>
	private static int RansDecInit(int[] state, int[] ptr, byte[] buf) {
		int p = ptr[0];
		if (p + 4 > buf.Length) {
			return 1;
			// not enough data
		}
		int x = (buf[p] & 0xFF) | ((buf[p + 1] & 0xFF) << 8) | ((buf[p + 2] & 0xFF) << 16) | ((buf[p + 3] & 0xFF) << 24);
		//TODO
		//        if (x < RANS_BYTE_L || x >= (RANS_BYTE_L << 8))
		//        {
		//            return 1; // state out of allowed range
		//        }
		ptr[0] = p + 4;
		state[0] = x;
		return 0;
	}

	/// <summary>Returns the current symbol bucket (lower scale_bits of state).</summary>
	private static int RansDecGet(int state, int scaleBits) {
		return state & ((1 << scaleBits) - 1);
	}

	/// <summary>Advances the rANS state by one symbol.</summary>
	/// <param name="state">current state (modified in place via array)</param>
	/// <param name="ptr">pointer to input position (modified)</param>
	/// <param name="buf">input byte array</param>
	/// <param name="endIdx">index after the last valid byte (exclusive)</param>
	/// <param name="start">start of symbol range</param>
	/// <param name="freq">symbol frequency</param>
	/// <param name="scaleBits">scale bits (usually 10)</param>
	private static void RansDecAdvance(int[] state, int[] ptr, byte[] buf, int endIdx, int start, int freq, int scaleBits) {
		int mask = (1 << scaleBits) - 1;
		int x = state[0];
		x = freq * (x >>> scaleBits) + (x & mask) - start;
		// Renormalize: read bytes while x < RANS_BYTE_L
		if (x < RANS_BYTE_L && ptr[0] < endIdx) {
			int p = ptr[0];
			do {
				x = (x << 8) | (buf[p++] & 0xFF);
			} while (x < RANS_BYTE_L && p < endIdx);
			ptr[0] = p;
		}
		state[0] = x;
	}

	/// <summary>Advances the state using a precomputed decoder symbol.</summary>
	private static void RansDecAdvanceSymbol(int[] state, int[] ptr, byte[] buf, int endIdx, RansDecSymbol sym, int scaleBits) {
		RansDecAdvance(state, ptr, buf, endIdx, sym.start, sym.freq, scaleBits);
	}

	/// <summary>Verifies that the final state equals RANS_BYTE_L.</summary>
	/// <returns>0 on success, 1 on failure</returns>
	private static int RansDecVerify(int state) {
		return (state == RANS_BYTE_L) ? 0 : 1;
	}

	/// <summary>Decodes the high‑bits of z1 (size L×N) from the compressed input.</summary>
	/// <param name="hbZ1">output array (flattened: L×N coefficients)</param>
	/// <param name="buf">input byte array containing compressed data</param>
	/// <param name="sizeIn">number of bytes in the compressed block</param>
	/// <returns>0 on success, 1 on error</returns>
	public virtual int DecodeHbZ1(int[] hbZ1, byte[] buf, int sizeIn) {
		int sizeHbZ1 = HaetaeParameters.N * @params.L;
		int[] state = new int[1];
		int[] ptr = new int[1];
		ptr[0] = 0;
		int endIdx = sizeIn;
		if (RansDecInit(state, ptr, buf) != 0) {
			return 1;
		}
		for (int i = 0; i < sizeHbZ1; i++) {
			int bucket = RansDecGet(state[0], SCALE_BITS);
			int s = @params.SymbolH_z1[bucket];
			if (s >= @params.M_hb_z1) {
				return 1;
			}
			hbZ1[i] = s - @params.Offset_hb_z1;
			RansDecAdvanceSymbol(state, ptr, buf, endIdx, @params.Dsyms_hb_z1[s], SCALE_BITS);
		}
		if (RansDecVerify(state[0]) != 0) {
			return 1;
		}
		if (ptr[0] != sizeIn) {
			return 1;
		}
		return 0;
	}

	/// <summary>Decodes the hint vector h (size K×N) from the compressed input.</summary>
	/// <param name="h">output array (flattened: K×N coefficients)</param>
	/// <param name="buf">input byte array</param>
	/// <param name="sizeIn">number of bytes in the compressed block</param>
	/// <returns>0 on success, 1 on error</returns>
	public virtual int DecodeH(int[] h, byte[] buf, int sizeIn) {
		int sizeH = HaetaeParameters.N * @params.K;
		int[] state = new int[1];
		int[] ptr = new int[1];
		ptr[0] = 0;
		int endIdx = sizeIn;
		if (RansDecInit(state, ptr, buf) != 0) {
			return 1;
		}
		short[] symbolH = @params.SymbolH;
		// Need to add this getter to HAETAEParameters
		RansDecSymbol[] dsyms = @params.Dsyms_h;
		for (int i = 0; i < sizeH; i++) {
			int bucket = RansDecGet(state[0], SCALE_BITS);
			int s = symbolH[bucket];
			if (s >= @params.M_h) {
				return 1;
			}
			int tmp = (H_CUT < s) ? (s + @params.Offset_h) : s;
			h[i] = tmp;
			RansDecAdvanceSymbol(state, ptr, buf, endIdx, dsyms[s], SCALE_BITS);
		}
		if (RansDecVerify(state[0]) != 0) {
			return 1;
		}
		if (ptr[0] != sizeIn) {
			return 1;
		}
		return 0;
	}

	/// <summary>Unpacks a HAETAE signature into its components.</summary>
	/// <param name="c">output challenge polynomial (length N, coefficients 0/1)</param>
	/// <param name="lowbitsZ1">output low bits of z1 (L × N)</param>
	/// <param name="highbitsZ1">output high bits of z1 (L × N)</param>
	/// <param name="h">output hint vector (K × N)</param>
	/// <param name="sig">input signature byte array (length CRYPTO_BYTES)</param>
	/// <returns>0 on success, 1 if the signature is malformed</returns>
	public virtual int UnpackSig(int[] c, int[][] lowbitsZ1, int[][] highbitsZ1, int[][] h, byte[] sig) {
		int offset = 0;
		// 1. Unpack challenge c (N bits → N/8 bytes)
		for (int i = 0; i < HaetaeParameters.N; i++) {
			c[i] = ((sbyte)sig[offset + i / 8] >> (i % 8)) & 1;
		}
		offset += HaetaeParameters.N / 8;
		// 2. Unpack low bits of z1 (L polynomials, each N signed bytes)
		for (int i = 0; i < @params.L; i++) {
			PolyDecomposedUnpack(lowbitsZ1[i], sig, offset + HaetaeParameters.N * i);
		}
		offset += @params.L * HaetaeParameters.N;
		// 3. Read compressed sizes (1 byte offset each)
		int sizeEncHbZ1 = (sig[offset] & 0xFF) + @params.BaseEncHbZ1;
		int sizeEncH = (sig[offset + 1] & 0xFF) + @params.BaseEncH;
		offset += 2;
		// Check overall size
		int minTotal = 2 + @params.L * HaetaeParameters.N + HaetaeParameters.SeedBytes + sizeEncH + sizeEncHbZ1;
		if (@params.CryptoBytes < minTotal) {
			return 1;
		}
		// 4. Decode highbits of z1
		int[] flatHbZ1 = new int[HaetaeParameters.N * @params.L];
		byte[] encHbZ1 = new byte[sizeEncHbZ1];
		JavaSystem.Arraycopy(sig, offset, encHbZ1, 0, sizeEncHbZ1);
		if (DecodeHbZ1(flatHbZ1, encHbZ1, sizeEncHbZ1) != 0) {
			return 1;
		}
		// Reshape into 2D array
		for (int i = 0; i < @params.L; i++) {
			JavaSystem.Arraycopy(flatHbZ1, i * HaetaeParameters.N, highbitsZ1[i], 0, HaetaeParameters.N);
		}
		offset += sizeEncHbZ1;
		// 5. Decode hint h
		int[] flatH = new int[HaetaeParameters.N * @params.K];
		byte[] encH = new byte[sizeEncH];
		JavaSystem.Arraycopy(sig, offset, encH, 0, sizeEncH);
		if (DecodeH(flatH, encH, sizeEncH) != 0) {
			return 1;
		}
		for (int i = 0; i < @params.K; i++) {
			JavaSystem.Arraycopy(flatH, i * HaetaeParameters.N, h[i], 0, HaetaeParameters.N);
		}
		offset += sizeEncH;
		// 6. Verify zero padding
		for (int i = offset; i < @params.CryptoBytes; i++) {
			if (sig[i] != 0) {
				return 1;
			}
		}
		return 0;
	}

	// ---------- Polynomial Composition ----------
	/// <summary>
	/// Composes a polynomial from its high and low parts.
	/// a = 256 * ha + la
	/// </summary>
	public virtual void PolyCompose(int[] a, int[] ha, int[] la) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			a[i] = ha[i] * 256 + la[i];
		}
	}

	// ---------- Squared Norms ----------
	/// <summary>Computes the squared ℓ₂‑norm of a vector of length L.</summary>
	public virtual long PolyveclSqnorm2(int[][] a) {
		long ret = 0;
		for (int i = 0; i < @params.L; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				long coeff = a[i][j];
				ret += coeff * coeff;
			}
		}
		return ret;
	}

	/// <summary>Computes the squared ℓ₂‑norm of a vector of length K.</summary>
	public virtual long PolyveckSqnorm2(int[][] b) {
		long ret = 0;
		for (int i = 0; i < @params.K; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				long coeff = b[i][j];
				ret += coeff * coeff;
			}
		}
		return ret;
	}

	// ---------- Vector Operations for Verification ----------
	/// <summary>
	/// Conditional subtraction: v -= maxHint if v &gt;= maxHint.
	/// maxHint = (DQ - 2) / ALPHA_HINT
	/// </summary>
	public virtual void PolyveckCsubDQ2ALPHA(int[][] v) {
		int maxHint = (HaetaeParameters.Dq - 2) / @params.AlphaHint;
		for (int i = 0; i < @params.K; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				int coeff = v[i][j];
				// if coeff >= maxHint, subtract maxHint
				int mask = ~((coeff - maxHint) >> 31);
				v[i][j] = coeff - (mask & maxHint);
			}
		}
	}

	/// <summary>Multiplies each coefficient by ALPHA_HINT.</summary>
	public virtual void PolyveckMulAlpha(int[][] v, int[][] u) {
		int alpha = @params.AlphaHint;
		for (int i = 0; i < @params.K; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				v[i][j] = u[i][j] * alpha;
			}
		}
	}

	/// <summary>Reduces each coefficient to the centered representation modulo 2Q.</summary>
	public virtual void PolyveckReduce2q(int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			PolyReduce2q(v[i]);
		}
	}

	private void PolyReduce2q(int[] a) {
		for (int i = 0; i < HaetaeParameters.N; i++) {
			a[i] = Reduce32_2q(a[i]);
		}
	}

	private int Reduce32_2q(int a) {
		// Use DQREC (precomputed reciprocal for 2Q)
		long t = ((long)a * DQREC) >> 32;
		long r = a - t * HaetaeParameters.Dq;
		// -4Q < r < 4Q
		r += (r >> 31) & (HaetaeParameters.Dq * 2);
		// 0 <= r < 4Q
		r -= ~((r - HaetaeParameters.Dq) >> 31) & HaetaeParameters.Dq;
		// 0 <= r < 2Q
		// Centered representation: if r >= Q, subtract 2Q (i.e., r - 2Q)
		r -= ~((r - HaetaeParameters.Q) >> 31) & HaetaeParameters.Dq;
		return (int)r;
	}

	/// <summary>Divides each coefficient by 2 (arithmetic right shift).</summary>
	public virtual void PolyveckDiv2(int[][] v) {
		for (int i = 0; i < @params.K; i++) {
			for (int j = 0; j < HaetaeParameters.N; j++) {
				v[i][j] >>= 1;
			}
		}
	}

	/// <summary>Verifies a HAETAE signature.</summary>
	/// <param name="sig">signature byte array (length CRYPTO_BYTES)</param>
	/// <param name="m">message to verify</param>
	/// <param name="pre">pre‑hash context (can be empty)</param>
	/// <param name="vk">public key byte array (CRYPTO_PUBLICKEYBYTES)</param>
	/// <returns>0 if signature is valid, -1 otherwise</returns>
	public virtual bool CryptoSignVerifyInternal(byte[] sig, byte[] m, byte[] pre, byte[] vk) {
		// 1. Check signature length
		if (sig.Length != @params.CryptoBytes) {
			return false;
		}
		// Buffers
		byte[] buf = new byte[@params.PolyveckHighbitsPackedBytes + HaetaeParameters.PolycPackedBytes];
		byte[] mu = new byte[HaetaeParameters.SeedBytes];
		// Matrix A1 (K × L)
		int[][][] A1 = Arrays.New<int>(@params.K, @params.L, HaetaeParameters.N);
		// Vectors and polynomials
		int[][] highz = Arrays.New<int>(@params.L, HaetaeParameters.N);
		// high bits of z1
		int[][] lowz = Arrays.New<int>(@params.L, HaetaeParameters.N);
		// low bits of z1
		int[][] z1 = Arrays.New<int>(@params.L, HaetaeParameters.N);
		// reconstructed z1
		int[][] h = Arrays.New<int>(@params.K, HaetaeParameters.N);
		// hint vector
		int[][] highbits = Arrays.New<int>(@params.K, HaetaeParameters.N);
		int[][] w = Arrays.New<int>(@params.K, HaetaeParameters.N);
		int[][] z2 = Arrays.New<int>(@params.K, HaetaeParameters.N);
		int[] c = new int[HaetaeParameters.N];
		int[] cprime = new int[HaetaeParameters.N];
		int[] wprime = new int[HaetaeParameters.N];
		// 2. Unpack public key → build matrix A1
		UnpackVk(A1, vk);
		// 3. Unpack signature
		if (UnpackSig(c, lowz, highz, h, sig) != 0) {
			return false;
		}
		// 4. Compose z1 = 256 * highz + lowz
		for (int i = 0; i < @params.L; i++) {
			PolyCompose(z1[i], highz[i], lowz[i]);
		}
		// 5. Compute squared norm of z1 and w' = LSB(z1[0] - c)
		long sqnorm2 = PolyveclSqnorm2(z1);
		int[] z1_0 = z1[0];
		for (int i = 0; i < HaetaeParameters.N; i++) {
			wprime[i] = (z1_0[i] - c[i]) & 1;
			// LSB of difference
		}
		// 6. A1 * NTT(z1)   (mod Q)
		PolyveclNtt(z1);
		PolymatklPointwiseMontgomery(highbits, A1, z1);
		PolyveckInvnttTomont(highbits);
		// 7. Recover A1 * z1 mod 2Q using CRT
		PolyveckPolyFromcrt(highbits, highbits, wprime);
		PolyveckFreeze2q(highbits);
		// 8. w1 = HighBits(highbits)
		PolyveckHighbitsHint(w, highbits);
		PolyveckAdd(w, w, h);
		PolyveckCsubDQ2ALPHA(w);
		// 9. Recover \tilde{z}_2
		PolyveckMulAlpha(z2, w);
		PolyveckSub(z2, z2, highbits);
		// Add wprime to the first polynomial of z2
		for (int i = 0; i < HaetaeParameters.N; i++) {
			z2[0][i] += wprime[i];
		}
		PolyveckReduce2q(z2);
		PolyveckDiv2(z2);
		// 10. Check final norm
		if (sqnorm2 + PolyveckSqnorm2(z2) > @params.B2Sq) {
			return false;
		}
		// 11. Compute challenge c' and compare
		PackVecHighbits(buf, 0, w);
		PackPolyLsb(buf, @params.PolyveckHighbitsPackedBytes, wprime);
		// mu = H(pk, pre, m)
		ShakeDigest shake = new ShakeDigest(256);
		shake.BlockUpdate(vk, 0, @params.PublicKeyBytes);
		if (pre != null) {
			shake.BlockUpdate(pre, 0, pre.Length);
		}
		shake.BlockUpdate(m, 0, m.Length);
		shake.OutputFinal(mu, 0, HaetaeParameters.SeedBytes);
		PolyChallenge(cprime, buf, mu);
		// Compare c and c'
		return global::Org.BouncyCastle.Utilities.Arrays.AreEqual(c, cprime);
	}

	static HaetaeEngine() {
		ZETAS = new int[] { 0, 26964, -16505, 22229, 30746, 20243, 19064, -31218, 9395, -30985, 22859, -8851, 32144, 13744, 21408, 17599, -16039, -22946, 6241, -19553, 10681, 22935, 22431, -29104, 28147, -27527, -29133, -20035, 20143, -11361, 30820, 25252, -22562, -6789, -10049, 9383, 16304, -12296, 16446, 18239, -1296, -19725, -32076, 11782, -17941, 29643, -8577, 7893, -21464, -19646, -15130, -2391, 30608, -23970, -16608, 19616, -7941, 26533, -19129, 27690, 7597, -11459, 10615, -9430, 11591, 7814, 12697, 32114, -3761, -9604, 19813, 20353, 17456, -16267, -19555, 598, -29942, 4538, 835, 15546, 3970, -27685, 1488, 8311, -12442, 31352, -17631, 1806, -5342, 9790, 29068, 16507, -29051, 22131, 6759, 15510, -14941, 28710, 1160, -31327, 24985, 11261, -10623, -27727, 21502, 18731, -16186, -4127, -18832, 12050, -14501, 7929, 29563, -31064, 5913, 5322, -16405, 2844, 29439, 5876, -9522, -18586, -9874, 23844, 30362, -21442, 9560, 17671, -27989, 3350, 787, -13857, 1657, -21224, -7374, -9190, 2464, 25555, -3529, -28772, 16588, -15739, 23475, 13666, 5764, 30980, 13633, -7401, -30317, 28847, 7682, -11808, -8796, 14864, -24162, -19194, 689, -1311, -31332, -16319, 1025, 10971, -23016, -2648, -21900, -12543, -25921, 28254, 28521, -16160, 12380, -12882, -30332, -16630, 23439, 7742, 17182, 17494, 5920, 13642, 7382, -18166, 21422, -30274, -28190, 13283, -20316, -9939, 10672, 21454, 6080, -17374, -29735, -25912, -10170, 3808, 10639, -26985, -10865, 25636, 17261, -26851, -8253, -3304, 18282, -2202, -31368, -22243, 13882, 12069, -11242, -7729, -10226, 1761, -27298, -4800, -17737, -22805, -3528, 65, 10770, 8908, -23751, 26934, 21921, -27010, -21944, 8889, -1035, 23224, -9488, -5823, -994, -20206, 7655, -16251, -22820, -27740, 15822, 23078, 13803, -8099, 2931, 9217, -21126, -14203, 25492, -12831, 7947, 17463, -12979, 29003, 31612, 26554, 8241, -20175 };
		brv8 = new int[] { 0, 128, 64, 192, 32, 160, 96, 224, 16, 144, 80, 208, 48, 176, 112, 240, 8, 136, 72, 200, 40, 168, 104, 232, 24, 152, 88, 216, 56, 184, 120, 248, 4, 132, 68, 196, 36, 164, 100, 228, 20, 148, 84, 212, 52, 180, 116, 244, 12, 140, 76, 204, 44, 172, 108, 236, 28, 156, 92, 220, 60, 188, 124, 252, 2, 130, 66, 194, 34, 162, 98, 226, 18, 146, 82, 210, 50, 178, 114, 242, 10, 138, 74, 202, 42, 170, 106, 234, 26, 154, 90, 218, 58, 186, 122, 250, 6, 134, 70, 198, 38, 166, 102, 230, 22, 150, 86, 214, 54, 182, 118, 246, 14, 142, 78, 206, 46, 174, 110, 238, 30, 158, 94, 222, 62, 190, 126, 254, 1, 129, 65, 193, 33, 161, 97, 225, 17, 145, 81, 209, 49, 177, 113, 241, 9, 137, 73, 201, 41, 169, 105, 233, 25, 153, 89, 217, 57, 185, 121, 249, 5, 133, 69, 197, 37, 165, 101, 229, 21, 149, 85, 213, 53, 181, 117, 245, 13, 141, 77, 205, 45, 173, 109, 237, 29, 157, 93, 221, 61, 189, 125, 253, 3, 131, 67, 195, 35, 163, 99, 227, 19, 147, 83, 211, 51, 179, 115, 243, 11, 139, 75, 203, 43, 171, 107, 235, 27, 155, 91, 219, 59, 187, 123, 251, 7, 135, 71, 199, 39, 167, 103, 231, 23, 151, 87, 215, 55, 183, 119, 247, 15, 143, 79, 207, 47, 175, 111, 239, 31, 159, 95, 223, 63, 191, 127, 255 };
		CDT = new long[] { 3266L, 6520L, 9748L, 12938L, 16079L, 19159L, 22168L, 25096L, 27934L, 30674L, 33309L, 35833L, 38241L, 40531L, 42698L, 44742L, 46663L, 48460L, 50135L, 51690L, 53128L, 54454L, 55670L, 56781L, 57794L, 58712L, 59541L, 60287L, 60956L, 61554L, 62085L, 62556L, 62972L, 63337L, 63657L, 63936L, 64178L, 64388L, 64569L, 64724L, 64857L, 64970L, 65066L, 65148L, 65216L, 65273L, 65321L, 65361L, 65394L, 65422L, 65444L, 65463L, 65478L, 65490L, 65500L, 65508L, 65514L, 65519L, 65523L, 65527L, 65529L, 65531L, 65533L, 65534L };
		roots = new HaetaeEngine.ComplexFp32_16[256];
		{
			// Initialize all 256 entries from the C array
			roots[0] = new HaetaeEngine.ComplexFp32_16(65536, 0);
			roots[1] = new HaetaeEngine.ComplexFp32_16(65531, -804);
			roots[2] = new HaetaeEngine.ComplexFp32_16(65516, -1608);
			roots[3] = new HaetaeEngine.ComplexFp32_16(65492, -2412);
			roots[4] = new HaetaeEngine.ComplexFp32_16(65457, -3216);
			roots[5] = new HaetaeEngine.ComplexFp32_16(65413, -4019);
			roots[6] = new HaetaeEngine.ComplexFp32_16(65358, -4821);
			roots[7] = new HaetaeEngine.ComplexFp32_16(65294, -5623);
			roots[8] = new HaetaeEngine.ComplexFp32_16(65220, -6424);
			roots[9] = new HaetaeEngine.ComplexFp32_16(65137, -7224);
			roots[10] = new HaetaeEngine.ComplexFp32_16(65043, -8022);
			roots[11] = new HaetaeEngine.ComplexFp32_16(64940, -8820);
			roots[12] = new HaetaeEngine.ComplexFp32_16(64827, -9616);
			roots[13] = new HaetaeEngine.ComplexFp32_16(64704, -10411);
			roots[14] = new HaetaeEngine.ComplexFp32_16(64571, -11204);
			roots[15] = new HaetaeEngine.ComplexFp32_16(64429, -11996);
			roots[16] = new HaetaeEngine.ComplexFp32_16(64277, -12785);
			roots[17] = new HaetaeEngine.ComplexFp32_16(64115, -13573);
			roots[18] = new HaetaeEngine.ComplexFp32_16(63944, -14359);
			roots[19] = new HaetaeEngine.ComplexFp32_16(63763, -15143);
			roots[20] = new HaetaeEngine.ComplexFp32_16(63572, -15924);
			roots[21] = new HaetaeEngine.ComplexFp32_16(63372, -16703);
			roots[22] = new HaetaeEngine.ComplexFp32_16(63162, -17479);
			roots[23] = new HaetaeEngine.ComplexFp32_16(62943, -18253);
			roots[24] = new HaetaeEngine.ComplexFp32_16(62714, -19024);
			roots[25] = new HaetaeEngine.ComplexFp32_16(62476, -19792);
			roots[26] = new HaetaeEngine.ComplexFp32_16(62228, -20557);
			roots[27] = new HaetaeEngine.ComplexFp32_16(61971, -21320);
			roots[28] = new HaetaeEngine.ComplexFp32_16(61705, -22078);
			roots[29] = new HaetaeEngine.ComplexFp32_16(61429, -22834);
			roots[30] = new HaetaeEngine.ComplexFp32_16(61145, -23586);
			roots[31] = new HaetaeEngine.ComplexFp32_16(60851, -24335);
			roots[32] = new HaetaeEngine.ComplexFp32_16(60547, -25080);
			roots[33] = new HaetaeEngine.ComplexFp32_16(60235, -25821);
			roots[34] = new HaetaeEngine.ComplexFp32_16(59914, -26558);
			roots[35] = new HaetaeEngine.ComplexFp32_16(59583, -27291);
			roots[36] = new HaetaeEngine.ComplexFp32_16(59244, -28020);
			roots[37] = new HaetaeEngine.ComplexFp32_16(58896, -28745);
			roots[38] = new HaetaeEngine.ComplexFp32_16(58538, -29466);
			roots[39] = new HaetaeEngine.ComplexFp32_16(58172, -30182);
			roots[40] = new HaetaeEngine.ComplexFp32_16(57798, -30893);
			roots[41] = new HaetaeEngine.ComplexFp32_16(57414, -31600);
			roots[42] = new HaetaeEngine.ComplexFp32_16(57022, -32303);
			roots[43] = new HaetaeEngine.ComplexFp32_16(56621, -33000);
			roots[44] = new HaetaeEngine.ComplexFp32_16(56212, -33692);
			roots[45] = new HaetaeEngine.ComplexFp32_16(55794, -34380);
			roots[46] = new HaetaeEngine.ComplexFp32_16(55368, -35062);
			roots[47] = new HaetaeEngine.ComplexFp32_16(54934, -35738);
			roots[48] = new HaetaeEngine.ComplexFp32_16(54491, -36410);
			roots[49] = new HaetaeEngine.ComplexFp32_16(54040, -37076);
			roots[50] = new HaetaeEngine.ComplexFp32_16(53581, -37736);
			roots[51] = new HaetaeEngine.ComplexFp32_16(53114, -38391);
			roots[52] = new HaetaeEngine.ComplexFp32_16(52639, -39040);
			roots[53] = new HaetaeEngine.ComplexFp32_16(52156, -39683);
			roots[54] = new HaetaeEngine.ComplexFp32_16(51665, -40320);
			roots[55] = new HaetaeEngine.ComplexFp32_16(51166, -40951);
			roots[56] = new HaetaeEngine.ComplexFp32_16(50660, -41576);
			roots[57] = new HaetaeEngine.ComplexFp32_16(50146, -42194);
			roots[58] = new HaetaeEngine.ComplexFp32_16(49624, -42806);
			roots[59] = new HaetaeEngine.ComplexFp32_16(49095, -43412);
			roots[60] = new HaetaeEngine.ComplexFp32_16(48559, -44011);
			roots[61] = new HaetaeEngine.ComplexFp32_16(48015, -44604);
			roots[62] = new HaetaeEngine.ComplexFp32_16(47464, -45190);
			roots[63] = new HaetaeEngine.ComplexFp32_16(46906, -45769);
			roots[64] = new HaetaeEngine.ComplexFp32_16(46341, -46341);
			roots[65] = new HaetaeEngine.ComplexFp32_16(45769, -46906);
			roots[66] = new HaetaeEngine.ComplexFp32_16(45190, -47464);
			roots[67] = new HaetaeEngine.ComplexFp32_16(44604, -48015);
			roots[68] = new HaetaeEngine.ComplexFp32_16(44011, -48559);
			roots[69] = new HaetaeEngine.ComplexFp32_16(43412, -49095);
			roots[70] = new HaetaeEngine.ComplexFp32_16(42806, -49624);
			roots[71] = new HaetaeEngine.ComplexFp32_16(42194, -50146);
			roots[72] = new HaetaeEngine.ComplexFp32_16(41576, -50660);
			roots[73] = new HaetaeEngine.ComplexFp32_16(40951, -51166);
			roots[74] = new HaetaeEngine.ComplexFp32_16(40320, -51665);
			roots[75] = new HaetaeEngine.ComplexFp32_16(39683, -52156);
			roots[76] = new HaetaeEngine.ComplexFp32_16(39040, -52639);
			roots[77] = new HaetaeEngine.ComplexFp32_16(38391, -53114);
			roots[78] = new HaetaeEngine.ComplexFp32_16(37736, -53581);
			roots[79] = new HaetaeEngine.ComplexFp32_16(37076, -54040);
			roots[80] = new HaetaeEngine.ComplexFp32_16(36410, -54491);
			roots[81] = new HaetaeEngine.ComplexFp32_16(35738, -54934);
			roots[82] = new HaetaeEngine.ComplexFp32_16(35062, -55368);
			roots[83] = new HaetaeEngine.ComplexFp32_16(34380, -55794);
			roots[84] = new HaetaeEngine.ComplexFp32_16(33692, -56212);
			roots[85] = new HaetaeEngine.ComplexFp32_16(33000, -56621);
			roots[86] = new HaetaeEngine.ComplexFp32_16(32303, -57022);
			roots[87] = new HaetaeEngine.ComplexFp32_16(31600, -57414);
			roots[88] = new HaetaeEngine.ComplexFp32_16(30893, -57798);
			roots[89] = new HaetaeEngine.ComplexFp32_16(30182, -58172);
			roots[90] = new HaetaeEngine.ComplexFp32_16(29466, -58538);
			roots[91] = new HaetaeEngine.ComplexFp32_16(28745, -58896);
			roots[92] = new HaetaeEngine.ComplexFp32_16(28020, -59244);
			roots[93] = new HaetaeEngine.ComplexFp32_16(27291, -59583);
			roots[94] = new HaetaeEngine.ComplexFp32_16(26558, -59914);
			roots[95] = new HaetaeEngine.ComplexFp32_16(25821, -60235);
			roots[96] = new HaetaeEngine.ComplexFp32_16(25080, -60547);
			roots[97] = new HaetaeEngine.ComplexFp32_16(24335, -60851);
			roots[98] = new HaetaeEngine.ComplexFp32_16(23586, -61145);
			roots[99] = new HaetaeEngine.ComplexFp32_16(22834, -61429);
			roots[100] = new HaetaeEngine.ComplexFp32_16(22078, -61705);
			roots[101] = new HaetaeEngine.ComplexFp32_16(21320, -61971);
			roots[102] = new HaetaeEngine.ComplexFp32_16(20557, -62228);
			roots[103] = new HaetaeEngine.ComplexFp32_16(19792, -62476);
			roots[104] = new HaetaeEngine.ComplexFp32_16(19024, -62714);
			roots[105] = new HaetaeEngine.ComplexFp32_16(18253, -62943);
			roots[106] = new HaetaeEngine.ComplexFp32_16(17479, -63162);
			roots[107] = new HaetaeEngine.ComplexFp32_16(16703, -63372);
			roots[108] = new HaetaeEngine.ComplexFp32_16(15924, -63572);
			roots[109] = new HaetaeEngine.ComplexFp32_16(15143, -63763);
			roots[110] = new HaetaeEngine.ComplexFp32_16(14359, -63944);
			roots[111] = new HaetaeEngine.ComplexFp32_16(13573, -64115);
			roots[112] = new HaetaeEngine.ComplexFp32_16(12785, -64277);
			roots[113] = new HaetaeEngine.ComplexFp32_16(11996, -64429);
			roots[114] = new HaetaeEngine.ComplexFp32_16(11204, -64571);
			roots[115] = new HaetaeEngine.ComplexFp32_16(10411, -64704);
			roots[116] = new HaetaeEngine.ComplexFp32_16(9616, -64827);
			roots[117] = new HaetaeEngine.ComplexFp32_16(8820, -64940);
			roots[118] = new HaetaeEngine.ComplexFp32_16(8022, -65043);
			roots[119] = new HaetaeEngine.ComplexFp32_16(7224, -65137);
			roots[120] = new HaetaeEngine.ComplexFp32_16(6424, -65220);
			roots[121] = new HaetaeEngine.ComplexFp32_16(5623, -65294);
			roots[122] = new HaetaeEngine.ComplexFp32_16(4821, -65358);
			roots[123] = new HaetaeEngine.ComplexFp32_16(4019, -65413);
			roots[124] = new HaetaeEngine.ComplexFp32_16(3216, -65457);
			roots[125] = new HaetaeEngine.ComplexFp32_16(2412, -65492);
			roots[126] = new HaetaeEngine.ComplexFp32_16(1608, -65516);
			roots[127] = new HaetaeEngine.ComplexFp32_16(804, -65531);
			roots[128] = new HaetaeEngine.ComplexFp32_16(0, -65536);
			roots[129] = new HaetaeEngine.ComplexFp32_16(-804, -65531);
			roots[130] = new HaetaeEngine.ComplexFp32_16(-1608, -65516);
			roots[131] = new HaetaeEngine.ComplexFp32_16(-2412, -65492);
			roots[132] = new HaetaeEngine.ComplexFp32_16(-3216, -65457);
			roots[133] = new HaetaeEngine.ComplexFp32_16(-4019, -65413);
			roots[134] = new HaetaeEngine.ComplexFp32_16(-4821, -65358);
			roots[135] = new HaetaeEngine.ComplexFp32_16(-5623, -65294);
			roots[136] = new HaetaeEngine.ComplexFp32_16(-6424, -65220);
			roots[137] = new HaetaeEngine.ComplexFp32_16(-7224, -65137);
			roots[138] = new HaetaeEngine.ComplexFp32_16(-8022, -65043);
			roots[139] = new HaetaeEngine.ComplexFp32_16(-8820, -64940);
			roots[140] = new HaetaeEngine.ComplexFp32_16(-9616, -64827);
			roots[141] = new HaetaeEngine.ComplexFp32_16(-10411, -64704);
			roots[142] = new HaetaeEngine.ComplexFp32_16(-11204, -64571);
			roots[143] = new HaetaeEngine.ComplexFp32_16(-11996, -64429);
			roots[144] = new HaetaeEngine.ComplexFp32_16(-12785, -64277);
			roots[145] = new HaetaeEngine.ComplexFp32_16(-13573, -64115);
			roots[146] = new HaetaeEngine.ComplexFp32_16(-14359, -63944);
			roots[147] = new HaetaeEngine.ComplexFp32_16(-15143, -63763);
			roots[148] = new HaetaeEngine.ComplexFp32_16(-15924, -63572);
			roots[149] = new HaetaeEngine.ComplexFp32_16(-16703, -63372);
			roots[150] = new HaetaeEngine.ComplexFp32_16(-17479, -63162);
			roots[151] = new HaetaeEngine.ComplexFp32_16(-18253, -62943);
			roots[152] = new HaetaeEngine.ComplexFp32_16(-19024, -62714);
			roots[153] = new HaetaeEngine.ComplexFp32_16(-19792, -62476);
			roots[154] = new HaetaeEngine.ComplexFp32_16(-20557, -62228);
			roots[155] = new HaetaeEngine.ComplexFp32_16(-21320, -61971);
			roots[156] = new HaetaeEngine.ComplexFp32_16(-22078, -61705);
			roots[157] = new HaetaeEngine.ComplexFp32_16(-22834, -61429);
			roots[158] = new HaetaeEngine.ComplexFp32_16(-23586, -61145);
			roots[159] = new HaetaeEngine.ComplexFp32_16(-24335, -60851);
			roots[160] = new HaetaeEngine.ComplexFp32_16(-25080, -60547);
			roots[161] = new HaetaeEngine.ComplexFp32_16(-25821, -60235);
			roots[162] = new HaetaeEngine.ComplexFp32_16(-26558, -59914);
			roots[163] = new HaetaeEngine.ComplexFp32_16(-27291, -59583);
			roots[164] = new HaetaeEngine.ComplexFp32_16(-28020, -59244);
			roots[165] = new HaetaeEngine.ComplexFp32_16(-28745, -58896);
			roots[166] = new HaetaeEngine.ComplexFp32_16(-29466, -58538);
			roots[167] = new HaetaeEngine.ComplexFp32_16(-30182, -58172);
			roots[168] = new HaetaeEngine.ComplexFp32_16(-30893, -57798);
			roots[169] = new HaetaeEngine.ComplexFp32_16(-31600, -57414);
			roots[170] = new HaetaeEngine.ComplexFp32_16(-32303, -57022);
			roots[171] = new HaetaeEngine.ComplexFp32_16(-33000, -56621);
			roots[172] = new HaetaeEngine.ComplexFp32_16(-33692, -56212);
			roots[173] = new HaetaeEngine.ComplexFp32_16(-34380, -55794);
			roots[174] = new HaetaeEngine.ComplexFp32_16(-35062, -55368);
			roots[175] = new HaetaeEngine.ComplexFp32_16(-35738, -54934);
			roots[176] = new HaetaeEngine.ComplexFp32_16(-36410, -54491);
			roots[177] = new HaetaeEngine.ComplexFp32_16(-37076, -54040);
			roots[178] = new HaetaeEngine.ComplexFp32_16(-37736, -53581);
			roots[179] = new HaetaeEngine.ComplexFp32_16(-38391, -53114);
			roots[180] = new HaetaeEngine.ComplexFp32_16(-39040, -52639);
			roots[181] = new HaetaeEngine.ComplexFp32_16(-39683, -52156);
			roots[182] = new HaetaeEngine.ComplexFp32_16(-40320, -51665);
			roots[183] = new HaetaeEngine.ComplexFp32_16(-40951, -51166);
			roots[184] = new HaetaeEngine.ComplexFp32_16(-41576, -50660);
			roots[185] = new HaetaeEngine.ComplexFp32_16(-42194, -50146);
			roots[186] = new HaetaeEngine.ComplexFp32_16(-42806, -49624);
			roots[187] = new HaetaeEngine.ComplexFp32_16(-43412, -49095);
			roots[188] = new HaetaeEngine.ComplexFp32_16(-44011, -48559);
			roots[189] = new HaetaeEngine.ComplexFp32_16(-44604, -48015);
			roots[190] = new HaetaeEngine.ComplexFp32_16(-45190, -47464);
			roots[191] = new HaetaeEngine.ComplexFp32_16(-45769, -46906);
			roots[192] = new HaetaeEngine.ComplexFp32_16(-46341, -46341);
			roots[193] = new HaetaeEngine.ComplexFp32_16(-46906, -45769);
			roots[194] = new HaetaeEngine.ComplexFp32_16(-47464, -45190);
			roots[195] = new HaetaeEngine.ComplexFp32_16(-48015, -44604);
			roots[196] = new HaetaeEngine.ComplexFp32_16(-48559, -44011);
			roots[197] = new HaetaeEngine.ComplexFp32_16(-49095, -43412);
			roots[198] = new HaetaeEngine.ComplexFp32_16(-49624, -42806);
			roots[199] = new HaetaeEngine.ComplexFp32_16(-50146, -42194);
			roots[200] = new HaetaeEngine.ComplexFp32_16(-50660, -41576);
			roots[201] = new HaetaeEngine.ComplexFp32_16(-51166, -40951);
			roots[202] = new HaetaeEngine.ComplexFp32_16(-51665, -40320);
			roots[203] = new HaetaeEngine.ComplexFp32_16(-52156, -39683);
			roots[204] = new HaetaeEngine.ComplexFp32_16(-52639, -39040);
			roots[205] = new HaetaeEngine.ComplexFp32_16(-53114, -38391);
			roots[206] = new HaetaeEngine.ComplexFp32_16(-53581, -37736);
			roots[207] = new HaetaeEngine.ComplexFp32_16(-54040, -37076);
			roots[208] = new HaetaeEngine.ComplexFp32_16(-54491, -36410);
			roots[209] = new HaetaeEngine.ComplexFp32_16(-54934, -35738);
			roots[210] = new HaetaeEngine.ComplexFp32_16(-55368, -35062);
			roots[211] = new HaetaeEngine.ComplexFp32_16(-55794, -34380);
			roots[212] = new HaetaeEngine.ComplexFp32_16(-56212, -33692);
			roots[213] = new HaetaeEngine.ComplexFp32_16(-56621, -33000);
			roots[214] = new HaetaeEngine.ComplexFp32_16(-57022, -32303);
			roots[215] = new HaetaeEngine.ComplexFp32_16(-57414, -31600);
			roots[216] = new HaetaeEngine.ComplexFp32_16(-57798, -30893);
			roots[217] = new HaetaeEngine.ComplexFp32_16(-58172, -30182);
			roots[218] = new HaetaeEngine.ComplexFp32_16(-58538, -29466);
			roots[219] = new HaetaeEngine.ComplexFp32_16(-58896, -28745);
			roots[220] = new HaetaeEngine.ComplexFp32_16(-59244, -28020);
			roots[221] = new HaetaeEngine.ComplexFp32_16(-59583, -27291);
			roots[222] = new HaetaeEngine.ComplexFp32_16(-59914, -26558);
			roots[223] = new HaetaeEngine.ComplexFp32_16(-60235, -25821);
			roots[224] = new HaetaeEngine.ComplexFp32_16(-60547, -25080);
			roots[225] = new HaetaeEngine.ComplexFp32_16(-60851, -24335);
			roots[226] = new HaetaeEngine.ComplexFp32_16(-61145, -23586);
			roots[227] = new HaetaeEngine.ComplexFp32_16(-61429, -22834);
			roots[228] = new HaetaeEngine.ComplexFp32_16(-61705, -22078);
			roots[229] = new HaetaeEngine.ComplexFp32_16(-61971, -21320);
			roots[230] = new HaetaeEngine.ComplexFp32_16(-62228, -20557);
			roots[231] = new HaetaeEngine.ComplexFp32_16(-62476, -19792);
			roots[232] = new HaetaeEngine.ComplexFp32_16(-62714, -19024);
			roots[233] = new HaetaeEngine.ComplexFp32_16(-62943, -18253);
			roots[234] = new HaetaeEngine.ComplexFp32_16(-63162, -17479);
			roots[235] = new HaetaeEngine.ComplexFp32_16(-63372, -16703);
			roots[236] = new HaetaeEngine.ComplexFp32_16(-63572, -15924);
			roots[237] = new HaetaeEngine.ComplexFp32_16(-63763, -15143);
			roots[238] = new HaetaeEngine.ComplexFp32_16(-63944, -14359);
			roots[239] = new HaetaeEngine.ComplexFp32_16(-64115, -13573);
			roots[240] = new HaetaeEngine.ComplexFp32_16(-64277, -12785);
			roots[241] = new HaetaeEngine.ComplexFp32_16(-64429, -11996);
			roots[242] = new HaetaeEngine.ComplexFp32_16(-64571, -11204);
			roots[243] = new HaetaeEngine.ComplexFp32_16(-64704, -10411);
			roots[244] = new HaetaeEngine.ComplexFp32_16(-64827, -9616);
			roots[245] = new HaetaeEngine.ComplexFp32_16(-64940, -8820);
			roots[246] = new HaetaeEngine.ComplexFp32_16(-65043, -8022);
			roots[247] = new HaetaeEngine.ComplexFp32_16(-65137, -7224);
			roots[248] = new HaetaeEngine.ComplexFp32_16(-65220, -6424);
			roots[249] = new HaetaeEngine.ComplexFp32_16(-65294, -5623);
			roots[250] = new HaetaeEngine.ComplexFp32_16(-65358, -4821);
			roots[251] = new HaetaeEngine.ComplexFp32_16(-65413, -4019);
			roots[252] = new HaetaeEngine.ComplexFp32_16(-65457, -3216);
			roots[253] = new HaetaeEngine.ComplexFp32_16(-65492, -2412);
			roots[254] = new HaetaeEngine.ComplexFp32_16(-65516, -1608);
			roots[255] = new HaetaeEngine.ComplexFp32_16(-65531, -804);
		}
	}
}
