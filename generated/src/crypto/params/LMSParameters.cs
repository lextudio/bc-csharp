namespace Org.BouncyCastle.Crypto.Parameters;

using Sharpen;

/*
 * An LMS parameter set: the LMS tree parameters paired with the LM-OTS parameters of its one-time keys.
 * Obtain instances via {@link #create(LMSigParameters, LMOtsParameters)}.
 */
public partial class LmsParameters {
	/*
	 * Pair LMS tree parameters with the LM-OTS parameters of its one-time keys.
	 *
	 * @param sigParameters the LMS tree parameters.
	 * @param otsParameters the LM-OTS one-time signature parameters.
	 * @return the parameter set.
	 * @throws NullPointerException if either argument is null.
	 */
	public static LmsParameters Create(LMSigParameters sigParameters, LMOtsParameters otsParameters) {
		return new LmsParameters(sigParameters, otsParameters);
	}

	private readonly LMSigParameters lmSigParam;

	private readonly LMOtsParameters lmOTSParam;

	/*
	 * @deprecated Use {@link #create(LMSigParameters, LMOtsParameters)}; this class is not intended to be subclassed
	 * and this constructor will be made private.
	 */
	public LmsParameters(LMSigParameters lmSigParam, LMOtsParameters lmOTSParam) {
		if (lmSigParam == null) {
			throw new System.ArgumentNullException(null, "lmSigParam cannot be null");
		}
		if (lmOTSParam == null) {
			throw new System.ArgumentNullException(null, "lmOTSParam cannot be null");
		}
		this.lmSigParam = lmSigParam;
		this.lmOTSParam = lmOTSParam;
	}

	public override bool Equals(object obj) {
		if ((object)this == (object)obj) {
			return true;
		}
		if (!(obj is LmsParameters)) {
			return false;
		}
		LmsParameters that = (LmsParameters)obj;
		return lmSigParam.Equals(that.lmSigParam) && lmOTSParam.Equals(that.lmOTSParam);
	}

	public override int GetHashCode() {
		return lmSigParam.GetHashCode() * 31 + lmOTSParam.GetHashCode();
	}

	public virtual LMSigParameters GetLMSigParam() {
		return lmSigParam;
	}

	public virtual LMOtsParameters GetLMOTSParam() {
		return lmOTSParam;
	}

	/*
	 * The strength a key generator reports for this parameter set: the total number of
	 * message bytes' worth of one-time keys the tree carries (2^h keys of m bytes).
	 */
	internal static int CalculateStrength(LmsParameters lmsParameters) {
		if (lmsParameters == null) {
			throw new System.ArgumentNullException(null, "lmsParameters cannot be null");
		}
		LMSigParameters sigParameters = lmsParameters.GetLMSigParam();
		return (1 << sigParameters.GetH()) * sigParameters.GetM();
	}
}
