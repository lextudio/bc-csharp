namespace Org.BouncyCastle.Pqc.Crypto.Uov;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class UovPrivateKeyParameters : UovKeyParameters {
	private readonly byte[] encoded;

	private readonly byte[] seed;

	public UovPrivateKeyParameters(UovParameters @params, byte[] encoded) : this(@params, encoded, null) {
	}

	/*
	 * Construct from the full classic encoding (sk_seed || O || P1 || S).
	 *
	 * @param params the parameter set.
	 * @param encoded the full secret-key encoding.
	 * @param seed optional 32-byte seed when the caller has it separately;
	 *             if non-null, must match the first 32 bytes of {@code encoded}.
	 */
	public UovPrivateKeyParameters(UovParameters @params, byte[] encoded, byte[] seed) : base(true, @params) {
		if (encoded == null) {
			throw new System.ArgumentNullException(null, "encoded cannot be null");
		}
		if (encoded.Length != @params.GetSecretKeyBytes()) {
			throw new System.ArgumentException("secret key encoding wrong length for " + @params.GetName());
		}
		this.encoded = Arrays.Clone(encoded);
		if (seed != null) {
			if (seed.Length != UovParameters.SK_SEED_BYTES) {
				throw new System.ArgumentException("seed must be " + UovParameters.SK_SEED_BYTES + " bytes");
			}
			byte[] embedded = new byte[UovParameters.SK_SEED_BYTES];
			JavaSystem.Arraycopy(encoded, 0, embedded, 0, UovParameters.SK_SEED_BYTES);
			if (!Arrays.ConstantTimeAreEqual(seed, embedded)) {
				throw new System.ArgumentException("seed does not match encoded sk_seed prefix");
			}
			this.seed = Arrays.Clone(seed);
		}
		else {
			this.seed = Arrays.CopyOfRange(encoded, 0, UovParameters.SK_SEED_BYTES);
		}
	}

	public virtual byte[] GetEncoded() {
		return Arrays.Clone(encoded);
	}

	public virtual byte[] GetSeed() {
		return Arrays.Clone(seed);
	}

	/*
	 * Package-private read-only view of the encoded key. Returns the
	 * internal byte[] without cloning so the engine can avoid allocating
	 * multi-MB defensive copies per sign call. Callers MUST treat the
	 * returned array as read-only; never mutate, never expose.
	 */
	internal virtual byte[] BorrowEncoded() {
		return encoded;
	}
}
