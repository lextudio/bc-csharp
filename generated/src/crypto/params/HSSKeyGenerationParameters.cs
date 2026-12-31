namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;
using KeyGenerationParameters = Org.BouncyCastle.Crypto.KeyGenerationParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class HssKeyGenerationParameters : KeyGenerationParameters {
	private static LmsParameters[] ValidateParameters(LmsParameters[] lmsParameters) {
		if (lmsParameters == null) {
			throw new System.ArgumentNullException(null, "lmsParameters cannot be null");
		}
		if (lmsParameters.Length < 1 || lmsParameters.Length > 8) {
			throw new System.ArgumentException("lmsParameters length should be between 1 and 8 inclusive");
		}
		// copy before checking the elements, so what was validated is what is kept
		LmsParameters[] copy = (LmsParameters[])((LmsParameters[])lmsParameters.Clone());
		for (int i = 0; i < copy.Length; ++i) {
			if (copy[i] == null) {
				throw new System.ArgumentException("HSS level " + i + " has no parameters", nameof(lmsParameters));
			}
			// SP 800-208 sec. 4: one hash function within each level and across the hierarchy
			if (!copy[i].UsesOneHashFunction()) {
				throw new System.ArgumentException("HSS level " + i + " mixes hash functions between its LMS tree and LM-OTS keys (SP 800-208 sec. 4)", nameof(lmsParameters));
			}
			if (!copy[i].UsesSameLmsHashFunctionAs(copy[0])) {
				throw new System.ArgumentException("HSS level " + i + " uses a different hash function from level 0 (SP 800-208 sec. 4)", nameof(lmsParameters));
			}
		}
		return copy;
	}

	private readonly LmsParameters[] lmsParameters;

	/// <summary>Base constructor - parameters and a source of randomness.</summary>
	/// <param name="lmsParameters">array of LMS parameters, one per level in the hierarchy (up to 8 levels).</param>
	/// <param name="random">the random byte source.</param>
	public HssKeyGenerationParameters(LmsParameters[] lmsParameters, SecureRandom random) : this(random, ValidateParameters(lmsParameters)) {
	}

	private HssKeyGenerationParameters(SecureRandom random, LmsParameters[] lmsParameters) : base(random, global::Org.BouncyCastle.Pqc.Crypto.Lms.LmsParameters.CalculateStrength(lmsParameters[0])) {
		this.lmsParameters = lmsParameters;
	}

	public virtual int Depth {
		get {
			return lmsParameters.Length;
		}
	}

	/// <summary>
	/// The parameters of one level of the hierarchy, 0 being the root; <see cref="HssKeyGenerationParameters.Depth"/> gives the range.
	/// </summary>
	/// <remarks>Throws <c>ArrayIndexOutOfBoundsException</c> if index is outside 0 .. getDepth() - 1.</remarks>
	public virtual LmsParameters GetLmsParameters(int index) {
		return lmsParameters[index];
	}

	public virtual LmsParameters[] LmsParameters {
		get {
			return (LmsParameters[])((LmsParameters[])lmsParameters.Clone());
		}
	}
}
