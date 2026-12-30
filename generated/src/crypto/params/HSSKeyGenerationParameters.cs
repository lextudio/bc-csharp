namespace Org.BouncyCastle.Crypto.Parameters;

using Sharpen;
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
				throw new System.ArgumentNullException(null, "HSS level " + i + " has no parameters");
			}
			// TODO Consider the SP 800-208 sec. 4 restrictions: one hash function within each level (LMS tree and
			// LM-OTS keys) and across the hierarchy. bc-csharp enforces both here; it is unclear what BC was aiming
			// for, since the RFC 8554 parameter sets allow mixing.
		}
		return copy;
	}

	private readonly LmsParameters[] lmsParameters;

	/*
	 * Base constructor - parameters and a source of randomness.
	 *
	 * @param lmsParameters array of LMS parameters, one per level in the hierarchy (up to 8 levels).
	 * @param random   the random byte source.
	 */
	public HssKeyGenerationParameters(LmsParameters[] lmsParameters, SecureRandom random) : this(random, ValidateParameters(lmsParameters)) {
	}

	private HssKeyGenerationParameters(SecureRandom random, LmsParameters[] lmsParameters) : base(random, LmsParameters.CalculateStrength(lmsParameters[0])) {
		this.lmsParameters = lmsParameters;
	}

	public virtual int GetDepth() {
		return lmsParameters.Length;
	}

	/*
	 * The parameters of one level of the hierarchy, 0 being the root; {@link #getDepth()} gives the range.
	 *
	 * @throws ArrayIndexOutOfBoundsException if index is outside 0 .. getDepth() - 1.
	 */
	public virtual LmsParameters GetLmsParameters(int index) {
		return lmsParameters[index];
	}

	public virtual LmsParameters[] GetLmsParameters() {
		return (LmsParameters[])((LmsParameters[])lmsParameters.Clone());
	}
}
