namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;

/// <summary>Universal hashing for FAEST v2.0.</summary>
/// <remarks>
/// <para>
/// Three families of hash, all parameterised by &amp;lambda; &amp;isin; {128, 192, 256}:
/// </para><list type="bullet">
///   <item><description>vole_hash — a polynomial universal hash over the witness
///       used for VOLE-in-the-Head consistency checks. Output: &amp;lambda;-bit
///       digest plus a <see cref="FaestParameters.UniversalHashB"/>-byte tail.</description></item>
///   <item><description>zk_hash — a streaming polynomial accumulator used inside
///       the zero-knowledge proof. Init / Update / Finalize state machine.</description></item>
///   <item><description>leaf_hash — a single-input hash over the BAVC leaves,
///       using the extended GF(23&amp;lambda;) field.</description></item>
/// </list>
/// <para>
/// Source of truth: <c>universal_hashing.c</c>.</para>
/// </remarks>
internal sealed partial class UniversalHashing {
	private UniversalHashing() {
	}

	// ===== vole_hash =====
	/// <summary>
	/// Lambda-dispatched vole_hash. Writes (&amp;lambda;/8 + <see cref="FaestParameters.UniversalHashB"/>)
	/// bytes into <c>h</c>. faest-ref: <c>vole_hash</c>, universal_hashing.c:145.
	/// </summary>
	internal static void VoleHash(byte[] h, int hOff, byte[] sd, int sdOff, byte[] x, int xOff, int ell, int lambda) {
		switch (lambda) {
		case 256:
			VoleHash256(h, hOff, sd, sdOff, x, xOff, ell);
			break;
		case 192:
			VoleHash192(h, hOff, sd, sdOff, x, xOff, ell);
			break;
		default:
			VoleHash128(h, hOff, sd, sdOff, x, xOff, ell);
			break;
		}
	}

	/// <summary>faest-ref: <c>vole_hash_128</c>, universal_hashing.c:40.</summary>
	internal static void VoleHash128(byte[] h, int hOff, byte[] sd, int sdOff, byte[] x, int xOff, int ell) {
		int bytes = Bf128.BYTES;
		// sd layout: r0||r1||r2||r3||s||t
		long[] r0 = new long[Bf128.LIMBS];
		Bf128.Load(r0, 0, sd, sdOff + 0 * bytes);
		long[] r1 = new long[Bf128.LIMBS];
		Bf128.Load(r1, 0, sd, sdOff + 1 * bytes);
		long[] r2 = new long[Bf128.LIMBS];
		Bf128.Load(r2, 0, sd, sdOff + 2 * bytes);
		long[] r3 = new long[Bf128.LIMBS];
		Bf128.Load(r3, 0, sd, sdOff + 3 * bytes);
		long[] s = new long[Bf128.LIMBS];
		Bf128.Load(s, 0, sd, sdOff + 4 * bytes);
		long t = Bf64.Load(sd, sdOff + 5 * bytes);
		int x1Off = xOff + (ell + 2 * bytes * 8) / 8;
		int lambdaBits = bytes * 8;
		int lengthLambda = (ell + 3 * lambdaBits - 1) / lambdaBits;
		// Zero-padded tail block.
		byte[] tmp = new byte[bytes];
		int tailLen = (ell + lambdaBits) % lambdaBits == 0 ? bytes : ((ell + lambdaBits) % lambdaBits) / 8;
		JavaSystem.Arraycopy(x, xOff + (lengthLambda - 1) * bytes, tmp, 0, tailLen);
		long[] h0 = new long[Bf128.LIMBS];
		Bf128.Load(h0, 0, tmp, 0);
		long[] runningS = new long[Bf128.LIMBS];
		JavaSystem.Arraycopy(s, 0, runningS, 0, Bf128.LIMBS);
		long[] block = new long[Bf128.LIMBS];
		long[] tmpMul = new long[Bf128.LIMBS];
		for (int i = 1; i != lengthLambda; ++i) {
			Bf128.Load(block, 0, x, xOff + (lengthLambda - 1 - i) * bytes);
			Bf128.Mul(tmpMul, 0, runningS, 0, block, 0);
			Bf128.AddInPlace(h0, 0, tmpMul, 0);
			// advance running_s *= s for next iteration
			Bf128.Mul(runningS, 0, runningS, 0, s, 0);
		}
		long h1 = ComputeH1(t, x, xOff, lambdaBits, ell);
		// h2 = r0 * h0  +  r1 * h1
		long[] h2 = new long[Bf128.LIMBS];
		Bf128.Mul(h2, 0, r0, 0, h0, 0);
		Bf128.Mul64(tmpMul, 0, r1, 0, h1);
		Bf128.AddInPlace(h2, 0, tmpMul, 0);
		// h3 = r2 * h0  +  r3 * h1
		long[] h3 = new long[Bf128.LIMBS];
		Bf128.Mul(h3, 0, r2, 0, h0, 0);
		Bf128.Mul64(tmpMul, 0, r3, 0, h1);
		Bf128.AddInPlace(h3, 0, tmpMul, 0);
		Bf128.Store(h, hOff, h2, 0);
		Bf128.Store(tmp, 0, h3, 0);
		JavaSystem.Arraycopy(tmp, 0, h, hOff + bytes, FaestParameters.UniversalHashB);
		XorInto(h, hOff, x, x1Off, bytes + FaestParameters.UniversalHashB);
	}

	/// <summary>faest-ref: <c>vole_hash_192</c>, universal_hashing.c:75.</summary>
	internal static void VoleHash192(byte[] h, int hOff, byte[] sd, int sdOff, byte[] x, int xOff, int ell) {
		int bytes = Bf192.BYTES;
		long[] r0 = new long[Bf192.LIMBS];
		Bf192.Load(r0, 0, sd, sdOff + 0 * bytes);
		long[] r1 = new long[Bf192.LIMBS];
		Bf192.Load(r1, 0, sd, sdOff + 1 * bytes);
		long[] r2 = new long[Bf192.LIMBS];
		Bf192.Load(r2, 0, sd, sdOff + 2 * bytes);
		long[] r3 = new long[Bf192.LIMBS];
		Bf192.Load(r3, 0, sd, sdOff + 3 * bytes);
		long[] s = new long[Bf192.LIMBS];
		Bf192.Load(s, 0, sd, sdOff + 4 * bytes);
		long t = Bf64.Load(sd, sdOff + 5 * bytes);
		int x1Off = xOff + (ell + 2 * bytes * 8) / 8;
		int lambdaBits = bytes * 8;
		int lengthLambda = (ell + 3 * lambdaBits - 1) / lambdaBits;
		byte[] tmp = new byte[bytes];
		int tailLen = (ell + lambdaBits) % lambdaBits == 0 ? bytes : ((ell + lambdaBits) % lambdaBits) / 8;
		JavaSystem.Arraycopy(x, xOff + (lengthLambda - 1) * bytes, tmp, 0, tailLen);
		long[] h0 = new long[Bf192.LIMBS];
		Bf192.Load(h0, 0, tmp, 0);
		long[] runningS = new long[Bf192.LIMBS];
		JavaSystem.Arraycopy(s, 0, runningS, 0, Bf192.LIMBS);
		long[] block = new long[Bf192.LIMBS];
		long[] tmpMul = new long[Bf192.LIMBS];
		for (int i = 1; i != lengthLambda; ++i) {
			Bf192.Load(block, 0, x, xOff + (lengthLambda - 1 - i) * bytes);
			Bf192.Mul(tmpMul, 0, runningS, 0, block, 0);
			Bf192.AddInPlace(h0, 0, tmpMul, 0);
			Bf192.Mul(runningS, 0, runningS, 0, s, 0);
		}
		long h1 = ComputeH1(t, x, xOff, lambdaBits, ell);
		long[] h2 = new long[Bf192.LIMBS];
		Bf192.Mul(h2, 0, r0, 0, h0, 0);
		Bf192.Mul64(tmpMul, 0, r1, 0, h1);
		Bf192.AddInPlace(h2, 0, tmpMul, 0);
		long[] h3 = new long[Bf192.LIMBS];
		Bf192.Mul(h3, 0, r2, 0, h0, 0);
		Bf192.Mul64(tmpMul, 0, r3, 0, h1);
		Bf192.AddInPlace(h3, 0, tmpMul, 0);
		Bf192.Store(h, hOff, h2, 0);
		Bf192.Store(tmp, 0, h3, 0);
		JavaSystem.Arraycopy(tmp, 0, h, hOff + bytes, FaestParameters.UniversalHashB);
		XorInto(h, hOff, x, x1Off, bytes + FaestParameters.UniversalHashB);
	}

	/// <summary>faest-ref: <c>vole_hash_256</c>, universal_hashing.c:110.</summary>
	internal static void VoleHash256(byte[] h, int hOff, byte[] sd, int sdOff, byte[] x, int xOff, int ell) {
		int bytes = Bf256.BYTES;
		long[] r0 = new long[Bf256.LIMBS];
		Bf256.Load(r0, 0, sd, sdOff + 0 * bytes);
		long[] r1 = new long[Bf256.LIMBS];
		Bf256.Load(r1, 0, sd, sdOff + 1 * bytes);
		long[] r2 = new long[Bf256.LIMBS];
		Bf256.Load(r2, 0, sd, sdOff + 2 * bytes);
		long[] r3 = new long[Bf256.LIMBS];
		Bf256.Load(r3, 0, sd, sdOff + 3 * bytes);
		long[] s = new long[Bf256.LIMBS];
		Bf256.Load(s, 0, sd, sdOff + 4 * bytes);
		long t = Bf64.Load(sd, sdOff + 5 * bytes);
		int x1Off = xOff + (ell + 2 * bytes * 8) / 8;
		int lambdaBits = bytes * 8;
		int lengthLambda = (ell + 3 * lambdaBits - 1) / lambdaBits;
		byte[] tmp = new byte[bytes];
		int tailLen = (ell + lambdaBits) % lambdaBits == 0 ? bytes : ((ell + lambdaBits) % lambdaBits) / 8;
		JavaSystem.Arraycopy(x, xOff + (lengthLambda - 1) * bytes, tmp, 0, tailLen);
		long[] h0 = new long[Bf256.LIMBS];
		Bf256.Load(h0, 0, tmp, 0);
		long[] runningS = new long[Bf256.LIMBS];
		JavaSystem.Arraycopy(s, 0, runningS, 0, Bf256.LIMBS);
		long[] block = new long[Bf256.LIMBS];
		long[] tmpMul = new long[Bf256.LIMBS];
		for (int i = 1; i != lengthLambda; ++i) {
			Bf256.Load(block, 0, x, xOff + (lengthLambda - 1 - i) * bytes);
			Bf256.Mul(tmpMul, 0, runningS, 0, block, 0);
			Bf256.AddInPlace(h0, 0, tmpMul, 0);
			Bf256.Mul(runningS, 0, runningS, 0, s, 0);
		}
		long h1 = ComputeH1(t, x, xOff, lambdaBits, ell);
		long[] h2 = new long[Bf256.LIMBS];
		Bf256.Mul(h2, 0, r0, 0, h0, 0);
		Bf256.Mul64(tmpMul, 0, r1, 0, h1);
		Bf256.AddInPlace(h2, 0, tmpMul, 0);
		long[] h3 = new long[Bf256.LIMBS];
		Bf256.Mul(h3, 0, r2, 0, h0, 0);
		Bf256.Mul64(tmpMul, 0, r3, 0, h1);
		Bf256.AddInPlace(h3, 0, tmpMul, 0);
		Bf256.Store(h, hOff, h2, 0);
		Bf256.Store(tmp, 0, h3, 0);
		JavaSystem.Arraycopy(tmp, 0, h, hOff + bytes, FaestParameters.UniversalHashB);
		XorInto(h, hOff, x, x1Off, bytes + FaestParameters.UniversalHashB);
	}

	/// <summary>
	/// Polynomial-in-t hash of the witness as a sequence of 64-bit blocks,
	/// walking the witness in reverse and zero-padding the final partial block.
	/// faest-ref: <c>compute_h1</c>, universal_hashing.c:16.
	/// </summary>
	private static long ComputeH1(long t, byte[] x, int xOff, int lambdaBits, int ell) {
		int lambdaBytes = lambdaBits / 8;
		int lengthLambda = (ell + 3 * lambdaBits - 1) / lambdaBits;
		byte[] tmp = new byte[FaestParameters.MaxLambda / 8];
		int tailLen = (ell + lambdaBits) % lambdaBits == 0 ? lambdaBytes : ((ell + lambdaBits) % lambdaBits) / 8;
		JavaSystem.Arraycopy(x, xOff + (lengthLambda - 1) * lambdaBytes, tmp, 0, tailLen);
		long h1 = 0L;
		long runningT = 1L;
		// bf64_one
		int i = 0;
		// walk the zero-padded "last block" first (reverse order, 8-byte chunks)
		for (; i < lambdaBytes; i += 8) {
			long block = Bf64.Load(tmp, lambdaBytes - i - 8);
			h1 ^= Bf64.Mul(runningT, block);
			runningT = Bf64.Mul(runningT, t);
		}
		// then the remaining blocks of x, in reverse
		for (; i < lengthLambda * lambdaBytes; i += 8) {
			long block = Bf64.Load(x, xOff + lengthLambda * lambdaBytes - i - 8);
			h1 ^= Bf64.Mul(runningT, block);
			runningT = Bf64.Mul(runningT, t);
		}
		return h1;
	}

	// ===== zk_hash =====
	/// <summary>
	/// Streaming polynomial accumulator over GF(2&amp;lambda;) for FAEST's
	/// zero-knowledge proof. State: <c>(h0, h1)</c> BF&amp;lambda; accumulators
	/// driven by multipliers <c>s</c> (BF&amp;lambda;) and <c>t</c> (bf64); the
	/// seed <c>sd</c> provides <c>r0, r1</c> at finalization.
	/// </summary>
	/// <remarks>
	/// faest-ref: <c>zk_hash_128_ctx</c> / <c>zk_hash_128_init</c> / update /
	/// finalize, universal_hashing.c:159-182. The 192/256 variants are inlined
	/// subclasses that override only the limb count and the field statics they
	/// dispatch to.
	/// </remarks>
	internal sealed partial class ZkHash128 {
		internal readonly long[] h0 = new long[Bf128.LIMBS];

		internal readonly long[] h1 = new long[Bf128.LIMBS];

		internal readonly long[] s = new long[Bf128.LIMBS];

		internal readonly long t;

		internal readonly byte[] sd;

		internal readonly int sdOff;

		internal readonly long[] tmp = new long[Bf128.LIMBS];

		internal ZkHash128(byte[] sd, int sdOff) {
			this.sd = sd;
			this.sdOff = sdOff;
			// sd layout for zk_hash: r0 || r1 || s || t (the vole_hash also packs
			// r2 || r3 after that, but zk_hash only needs the first four).
			Bf128.Zero(h0, 0);
			Bf128.Zero(h1, 0);
			Bf128.Load(s, 0, sd, sdOff + 2 * Bf128.BYTES);
			this.t = Bf64.Load(sd, sdOff + 3 * Bf128.BYTES);
		}

		/// <summary>Absorb one element <c>v</c>: h0 := h0*s + v; h1 := h1*t + v.</summary>
		internal void Update(long[] v, int vOff) {
			Bf128.Mul(tmp, 0, h0, 0, s, 0);
			Bf128.Add(h0, 0, tmp, 0, v, vOff);
			Bf128.Mul64(tmp, 0, h1, 0, t);
			Bf128.Add(h1, 0, tmp, 0, v, vOff);
		}

		/// <summary>Squeeze: h = r0*h0 + r1*h1 + x1.</summary>
		internal void Finalize(byte[] h, int hOff, long[] x1, int x1Off) {
			long[] r0 = new long[Bf128.LIMBS];
			Bf128.Load(r0, 0, sd, sdOff);
			long[] r1 = new long[Bf128.LIMBS];
			Bf128.Load(r1, 0, sd, sdOff + Bf128.BYTES);
			long[] @out = new long[Bf128.LIMBS];
			Bf128.Mul(@out, 0, r0, 0, h0, 0);
			long[] t2 = new long[Bf128.LIMBS];
			Bf128.Mul(t2, 0, r1, 0, h1, 0);
			Bf128.AddInPlace(@out, 0, t2, 0);
			Bf128.AddInPlace(@out, 0, x1, x1Off);
			Bf128.Store(h, hOff, @out, 0);
		}
	}

	internal sealed partial class ZkHash192 {
		internal readonly long[] h0 = new long[Bf192.LIMBS];

		internal readonly long[] h1 = new long[Bf192.LIMBS];

		internal readonly long[] s = new long[Bf192.LIMBS];

		internal readonly long t;

		internal readonly byte[] sd;

		internal readonly int sdOff;

		internal readonly long[] tmp = new long[Bf192.LIMBS];

		internal ZkHash192(byte[] sd, int sdOff) {
			this.sd = sd;
			this.sdOff = sdOff;
			Bf192.Zero(h0, 0);
			Bf192.Zero(h1, 0);
			Bf192.Load(s, 0, sd, sdOff + 2 * Bf192.BYTES);
			this.t = Bf64.Load(sd, sdOff + 3 * Bf192.BYTES);
		}

		internal void Update(long[] v, int vOff) {
			Bf192.Mul(tmp, 0, h0, 0, s, 0);
			Bf192.Add(h0, 0, tmp, 0, v, vOff);
			Bf192.Mul64(tmp, 0, h1, 0, t);
			Bf192.Add(h1, 0, tmp, 0, v, vOff);
		}

		internal void Finalize(byte[] h, int hOff, long[] x1, int x1Off) {
			long[] r0 = new long[Bf192.LIMBS];
			Bf192.Load(r0, 0, sd, sdOff);
			long[] r1 = new long[Bf192.LIMBS];
			Bf192.Load(r1, 0, sd, sdOff + Bf192.BYTES);
			long[] @out = new long[Bf192.LIMBS];
			Bf192.Mul(@out, 0, r0, 0, h0, 0);
			long[] t2 = new long[Bf192.LIMBS];
			Bf192.Mul(t2, 0, r1, 0, h1, 0);
			Bf192.AddInPlace(@out, 0, t2, 0);
			Bf192.AddInPlace(@out, 0, x1, x1Off);
			Bf192.Store(h, hOff, @out, 0);
		}
	}

	internal sealed partial class ZkHash256 {
		internal readonly long[] h0 = new long[Bf256.LIMBS];

		internal readonly long[] h1 = new long[Bf256.LIMBS];

		internal readonly long[] s = new long[Bf256.LIMBS];

		internal readonly long t;

		internal readonly byte[] sd;

		internal readonly int sdOff;

		internal readonly long[] tmp = new long[Bf256.LIMBS];

		internal ZkHash256(byte[] sd, int sdOff) {
			this.sd = sd;
			this.sdOff = sdOff;
			Bf256.Zero(h0, 0);
			Bf256.Zero(h1, 0);
			Bf256.Load(s, 0, sd, sdOff + 2 * Bf256.BYTES);
			this.t = Bf64.Load(sd, sdOff + 3 * Bf256.BYTES);
		}

		internal void Update(long[] v, int vOff) {
			Bf256.Mul(tmp, 0, h0, 0, s, 0);
			Bf256.Add(h0, 0, tmp, 0, v, vOff);
			Bf256.Mul64(tmp, 0, h1, 0, t);
			Bf256.Add(h1, 0, tmp, 0, v, vOff);
		}

		internal void Finalize(byte[] h, int hOff, long[] x1, int x1Off) {
			long[] r0 = new long[Bf256.LIMBS];
			Bf256.Load(r0, 0, sd, sdOff);
			long[] r1 = new long[Bf256.LIMBS];
			Bf256.Load(r1, 0, sd, sdOff + Bf256.BYTES);
			long[] @out = new long[Bf256.LIMBS];
			Bf256.Mul(@out, 0, r0, 0, h0, 0);
			long[] t2 = new long[Bf256.LIMBS];
			Bf256.Mul(t2, 0, r1, 0, h1, 0);
			Bf256.AddInPlace(@out, 0, t2, 0);
			Bf256.AddInPlace(@out, 0, x1, x1Off);
			Bf256.Store(h, hOff, @out, 0);
		}
	}

	// ===== leaf_hash =====
	/// <summary>
	/// Lambda-dispatched leaf_hash. faest-ref: <c>leaf_hash</c>,
	/// universal_hashing.c:299.
	/// </summary>
	internal static void LeafHash(byte[] h, int hOff, byte[] sd, int sdOff, byte[] x, int xOff, int lambda) {
		switch (lambda) {
		case 256:
			LeafHash256(h, hOff, sd, sdOff, x, xOff);
			break;
		case 192:
			LeafHash192(h, hOff, sd, sdOff, x, xOff);
			break;
		default:
			LeafHash128(h, hOff, sd, sdOff, x, xOff);
			break;
		}
	}

	/// <summary>faest-ref: <c>leaf_hash_128</c>, universal_hashing.c:263.</summary>
	internal static void LeafHash128(byte[] h, int hOff, byte[] sd, int sdOff, byte[] x, int xOff) {
		long[] u = new long[Bf384.LIMBS];
		Bf384.Load(u, 0, sd, sdOff);
		long[] x0 = new long[Bf128.LIMBS];
		Bf128.Load(x0, 0, x, xOff);
		long[] x1 = new long[Bf384.LIMBS];
		Bf384.Load(x1, 0, x, xOff + Bf128.BYTES);
		long[] @out = new long[Bf384.LIMBS];
		Bf384.Mul128(@out, 0, u, 0, x0, 0);
		Bf384.AddInPlace(@out, 0, x1, 0);
		Bf384.Store(h, hOff, @out, 0);
	}

	/// <summary>faest-ref: <c>leaf_hash_192</c>, universal_hashing.c:275.</summary>
	internal static void LeafHash192(byte[] h, int hOff, byte[] sd, int sdOff, byte[] x, int xOff) {
		long[] u = new long[Bf576.LIMBS];
		Bf576.Load(u, 0, sd, sdOff);
		long[] x0 = new long[Bf192.LIMBS];
		Bf192.Load(x0, 0, x, xOff);
		long[] x1 = new long[Bf576.LIMBS];
		Bf576.Load(x1, 0, x, xOff + Bf192.BYTES);
		long[] @out = new long[Bf576.LIMBS];
		Bf576.Mul192(@out, 0, u, 0, x0, 0);
		Bf576.AddInPlace(@out, 0, x1, 0);
		Bf576.Store(h, hOff, @out, 0);
	}

	/// <summary>faest-ref: <c>leaf_hash_256</c>, universal_hashing.c:287.</summary>
	internal static void LeafHash256(byte[] h, int hOff, byte[] sd, int sdOff, byte[] x, int xOff) {
		long[] u = new long[Bf768.LIMBS];
		Bf768.Load(u, 0, sd, sdOff);
		long[] x0 = new long[Bf256.LIMBS];
		Bf256.Load(x0, 0, x, xOff);
		long[] x1 = new long[Bf768.LIMBS];
		Bf768.Load(x1, 0, x, xOff + Bf256.BYTES);
		long[] @out = new long[Bf768.LIMBS];
		Bf768.Mul256(@out, 0, u, 0, x0, 0);
		Bf768.AddInPlace(@out, 0, x1, 0);
		Bf768.Store(h, hOff, @out, 0);
	}

	// ===== helpers =====
	/// <summary><c>dst[off..off+len] ^= src[srcOff..srcOff+len]</c>.</summary>
	private static void XorInto(byte[] dst, int off, byte[] src, int srcOff, int len) {
		for (int i = 0; i < len; i++) {
			dst[off + i] ^= src[srcOff + i];
		}
	}
}
