namespace Org.BouncyCastle.Pqc.Crypto.Faest;

using Org.BouncyCastle.Sharpen;
using IMemoable = Org.BouncyCastle.Utilities.IMemoable;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

/// <summary>FAEST v2.0 random-oracle wrapper over SHAKE128 / SHAKE256.</summary>
/// <remarks>
/// <para>
/// The reference implementation defines five distinct oracle entry points
/// (<c>H_0</c> … <c>H_4</c>) plus four sub-variants of <c>H_2</c>.
/// All nine share the same construction:
/// </para><list type="number">
///   <item><description>Initialise SHAKE128 if <c>lambda == 128</c>, else SHAKE256.</description></item>
///   <item><description>Absorb the caller's input data.</description></item>
///   <item><description>Absorb a one-byte domain-separation tag.</description></item>
///   <item><description>Squeeze the requested output length(s).</description></item>
/// </list>
/// Domain-separation tags (faest-ref <c>random_oracle.c</c>:12-19):
/// <list type="bullet">
///   <item><description><c>DOMAIN_H0</c> = 0</description></item>
///   <item><description><c>DOMAIN_H1</c> = 1</description></item>
///   <item><description><c>DOMAIN_H2_0</c> = 8, <c>DOMAIN_H2_1</c> = 9,
///       <c>DOMAIN_H2_2</c> = 10, <c>DOMAIN_H2_3</c> = 11</description></item>
///   <item><description><c>DOMAIN_H3</c> = 3</description></item>
///   <item><description><c>DOMAIN_H4</c> = 4</description></item>
/// </list>
/// <para>
/// Source of truth: faest-ref <c>random_oracle.c</c>.
/// </para><para>
/// The <c>H0_x4</c> / <c>H0_x4_*</c> four-way parallel API from the reference
/// is intentionally not ported: the C code's x4 path only matters when an SIMD
/// Keccak permutation is available (OQS / AVX2), and PQClean falls back to four
/// sequential SHAKE invocations otherwise. The Java port runs four sequential
/// SHAKEs directly, which is what the reference does without x4 acceleration.</para>
/// </remarks>
internal sealed partial class RandomOracle {
	internal const byte DOMAIN_H0 = 0;

	internal const byte DOMAIN_H1 = 1;

	internal const byte DOMAIN_H2_0 = 8;

	internal const byte DOMAIN_H2_1 = 9;

	internal const byte DOMAIN_H2_2 = 10;

	internal const byte DOMAIN_H2_3 = 11;

	internal const byte DOMAIN_H3 = 3;

	internal const byte DOMAIN_H4 = 4;

	private readonly ShakeDigest shake;

	/// <summary>Create a new oracle. <c>lambda</c> must be 128, 192 or 256.</summary>
	internal RandomOracle(int lambda) {
		// faest-ref hash_shake.h: SHAKE128 only for lambda == 128, else SHAKE256.
		this.shake = new ShakeDigest(lambda == 128 ? 128 : 256);
	}

	private RandomOracle(ShakeDigest seed) {
		this.shake = seed;
	}

	/// <summary>Absorb <c>src[off..off+len]</c> into the sponge.</summary>
	internal void Absorb(byte[] src, int off, int len) {
		shake.BlockUpdate(src, off, len);
	}

	/// <summary>Convenience: absorb the entire array.</summary>
	internal void Absorb(byte[] src) {
		shake.BlockUpdate(src, 0, src.Length);
	}

	/// <summary>Absorb a single byte (typically a domain-separation tag).</summary>
	internal void AbsorbByte(byte b) {
		shake.Update(b);
	}

	/// <summary>
	/// Incrementally squeeze <c>len</c> bytes into <c>dst[off..off+len]</c>.
	/// The first squeeze call implicitly finalises the absorb phase. Subsequent
	/// calls continue the squeeze (the SHAKE state is preserved).
	/// </summary>
	internal void Squeeze(byte[] dst, int off, int len) {
		shake.Output(dst, off, len);
	}

	/// <summary>
	/// Return an independent oracle whose absorbed state is identical to this
	/// one's. Used by the reference's <c>H2_copy</c> pattern, where the same
	/// partial transcript is squeezed under four different domain separators.
	/// The returned oracle and this one are independent thereafter.
	/// </summary>
	internal RandomOracle Copy() {
		return new RandomOracle((ShakeDigest)((IMemoable)shake).Copy());
	}

	// ----- One-shot helpers matching faest-ref random_oracle.c entry points. -----
	/// <summary>H_0: absorb <c>src</c>, then squeeze a <c>seed</c> and a <c>commitment</c>.</summary>
	/// <remarks>
	/// <code>
	///   H_0(lambda, src) = (seed || commitment)
	/// </code>
	/// faest-ref: <c>H0_init</c> / <c>H0_update</c> / <c>H0_final</c>.
	/// </remarks>
	internal static void H0(int lambda, byte[] src, int srcOff, int srcLen, byte[] seed, int seedOff, int seedLen, byte[] commitment, int commitOff, int commitLen) {
		RandomOracle ro = new RandomOracle(lambda);
		ro.Absorb(src, srcOff, srcLen);
		ro.AbsorbByte(DOMAIN_H0);
		ro.Squeeze(seed, seedOff, seedLen);
		ro.Squeeze(commitment, commitOff, commitLen);
	}

	/// <summary>
	/// H_1: absorb <c>src</c>, squeeze <c>digest</c>.
	/// faest-ref: <c>H1_init</c> / <c>H1_update</c> / <c>H1_final</c>.
	/// </summary>
	internal static void H1(int lambda, byte[] src, int srcOff, int srcLen, byte[] digest, int digestOff, int digestLen) {
		RandomOracle ro = new RandomOracle(lambda);
		ro.Absorb(src, srcOff, srcLen);
		ro.AbsorbByte(DOMAIN_H1);
		ro.Squeeze(digest, digestOff, digestLen);
	}

	/// <summary>
	/// H_3: absorb <c>src</c>, squeeze <c>digest</c> and a fresh <c>iv</c>
	/// (<see cref="FaestParameters.IvSize"/> bytes).
	/// faest-ref: <c>H3_init</c> / <c>H3_update</c> / <c>H3_final</c>.
	/// </summary>
	internal static void H3(int lambda, byte[] src, int srcOff, int srcLen, byte[] digest, int digestOff, int digestLen, byte[] iv, int ivOff) {
		RandomOracle ro = new RandomOracle(lambda);
		ro.Absorb(src, srcOff, srcLen);
		ro.AbsorbByte(DOMAIN_H3);
		ro.Squeeze(digest, digestOff, digestLen);
		ro.Squeeze(iv, ivOff, FaestParameters.IvSize);
	}

	/// <summary>
	/// H_4: absorb a pre-IV (<see cref="FaestParameters.IvSize"/> bytes), squeeze
	/// the post-IV.
	/// faest-ref: <c>H4_init</c> / <c>H4_update</c> / <c>H4_final</c>.
	/// </summary>
	internal static void H4(int lambda, byte[] preIv, int preIvOff, byte[] iv, int ivOff) {
		RandomOracle ro = new RandomOracle(lambda);
		ro.Absorb(preIv, preIvOff, FaestParameters.IvSize);
		ro.AbsorbByte(DOMAIN_H4);
		ro.Squeeze(iv, ivOff, FaestParameters.IvSize);
	}
}
