namespace Org.BouncyCastle.Pqc.Crypto.Uov;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class UovPrivateKeyParameters : UovKeyParameters {
	private readonly byte[] encoded;

	private readonly byte[] seed;

	public UovPrivateKeyParameters(UovParameters @params, byte[] encoded) : this(@params, encoded, null) {
	}

	/// <summary>Construct from the full classic encoding (sk_seed || O || P1 || S).</summary>
	/// <param name="params">the parameter set.</param>
	/// <param name="encoded">the full secret-key encoding.</param>
	/// <param name="seed">
	/// optional 32-byte seed when the caller has it separately;
	///             if non-null, must match the first 32 bytes of <c>encoded</c>.
	/// </param>
	public UovPrivateKeyParameters(UovParameters @params, byte[] encoded, byte[] seed) : base(true, @params) {
		if (encoded == null) {
			throw new System.ArgumentNullException(null, "encoded cannot be null");
		}
		if (encoded.Length != @params.SecretKeyBytes) {
			throw new System.ArgumentException("secret key encoding wrong length for " + @params.Name);
		}
		this.encoded = Arrays.Clone(encoded);
		if (seed != null) {
			if (seed.Length != UovParameters.SkSeedBytes) {
				throw new System.ArgumentException("seed must be " + UovParameters.SkSeedBytes + " bytes");
			}
			byte[] embedded = new byte[UovParameters.SkSeedBytes];
			JavaSystem.Arraycopy(encoded, 0, embedded, 0, UovParameters.SkSeedBytes);
			if (!Arrays.ConstantTimeAreEqual(seed, embedded)) {
				throw new System.ArgumentException("seed does not match encoded sk_seed prefix");
			}
			this.seed = Arrays.Clone(seed);
		}
		else {
			this.seed = Arrays.CopyOfRange(encoded, 0, UovParameters.SkSeedBytes);
		}
	}

	public virtual byte[] Encoded {
		get {
			return Arrays.Clone(encoded);
		}
	}

	public virtual byte[] Seed {
		get {
			return Arrays.Clone(seed);
		}
	}

	/// <summary>
	/// Package-private read-only view of the encoded key. Returns the
	/// internal byte[] without cloning so the engine can avoid allocating
	/// multi-MB defensive copies per sign call. Callers MUST treat the
	/// returned array as read-only; never mutate, never expose.
	/// </summary>
	internal virtual byte[] BorrowEncoded() {
		return encoded;
	}
}
