namespace Org.BouncyCastle.Pqc.Crypto.Sqisign;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>The randomness of one key generation or signature: port of <c>src/common/generic/prng.c</c>.</summary>
/// <remarks>
/// Each operation takes one 48-byte root seed from the caller's random source; every random choice after that comes
/// from one of four SHAKE256 streams derived from it, <c>SHAKE256(seed || d)</c> for the 3-byte separators "key",
/// "com", "res" and "def", each squeezed incrementally. "def" is the stream the C code reads through its thread-local
/// <c>PRNG_default_domain</c>: the Las Vegas subroutines (the random witnesses of the primality test, the non-residue
/// of Tonelli-Shanks, qlapoty's first loop, the short equivalent ideals of the response). Here it is passed explicitly
/// instead; every <see cref="SQIsignPrng.Domain"/> knows the "def" stream of its operation.
/// </remarks>
internal sealed partial class SQIsignPrng {
	/// <summary><c>PRNG_SEED_BYTES</c>.</summary>
	internal const int SEED_BYTES = 48;

	internal const string KEYGEN = "key";

	internal const string COMMITMENT = "com";

	internal const string RESPONSE = "res";

	internal const string DEFAULT = "def";

	private readonly byte[] seed;

	/// <summary><c>PRNG_default_domain</c>.</summary>
	internal readonly SQIsignPrng.Domain def;

	/// <summary>The streams <c>domain</c> has derived, for <c>clear</c>.</summary>
	private SQIsignPrng.Domain[] derived = new SQIsignPrng.Domain[2];

	private int derivedCount = 0;

	/// <summary><c>prng_seed</c> with the 48 bytes the caller drew.</summary>
	internal SQIsignPrng(byte[] seed) {
		if (seed.Length != SEED_BYTES) {
			throw new System.ArgumentException("seed must be " + SEED_BYTES + " bytes");
		}
		this.seed = Arrays.Clone(seed);
		this.def = new SQIsignPrng.Domain(this.seed, DEFAULT, null);
	}

	/// <summary>
	/// <c>prng_domain_seed</c>: a fresh stream for the separator <c>sep</c>. Deriving the same separator twice gives
	/// the same stream from its start, as in the C code.
	/// </summary>
	internal SQIsignPrng.Domain DoDomain(string sep) {
		SQIsignPrng.Domain d = new SQIsignPrng.Domain(seed, sep, def);
		if (derivedCount == derived.Length) {
			SQIsignPrng.Domain[] grown = new SQIsignPrng.Domain[2 * derived.Length];
			JavaSystem.Arraycopy(derived, 0, grown, 0, derivedCount);
			derived = grown;
		}
		derived[derivedCount++] = d;
		return d;
	}

	/// <summary>
	/// <c>prng_clear</c>: zeroise the root seed, the "def" stream and every stream <c>domain</c> derived, whether or
	/// not its user has cleared it already.
	/// </summary>
	internal void Clear() {
		Arrays.Fill(seed, unchecked((byte)(0)));
		def.Clear();
		for (int i = 0; i < derivedCount; i++) {
			derived[i].Clear();
		}
	}

	/// <summary><c>prng_domain_ctx_t</c>: one SHAKE256 stream.</summary>
	internal sealed partial class Domain {
		internal readonly ShakeDigest shake;

		/// <summary>The "def" stream of the same operation (this one, for "def" itself).</summary>
		internal readonly SQIsignPrng.Domain def;

		internal Domain(byte[] seed, string sep, SQIsignPrng.Domain def) {
			byte[] d = Strings.ToByteArray(sep);
			if (d.Length != 3) {
				throw new System.ArgumentException("domain separator must be 3 characters");
			}
			this.shake = new ShakeDigest(256);
			shake.BlockUpdate(seed, 0, seed.Length);
			shake.BlockUpdate(d, 0, d.Length);
			this.def = (def == null) ? this : def;
		}

		/// <summary><c>prng_random_bytes</c>: the next len bytes of the stream.</summary>
		internal void RandomBytes(byte[] @out, int off, int len) {
			shake.Output(@out, off, len);
		}

		/// <summary>
		/// <c>prng_domain_clear</c>: zeroise the stream's state (it starts over from an empty input after this).
		/// </summary>
		internal void Clear() {
			shake.Reset();
		}
	}
}
