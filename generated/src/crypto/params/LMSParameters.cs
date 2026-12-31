namespace Org.BouncyCastle.Pqc.Crypto.Lms;

using Org.BouncyCastle.Sharpen;

/// <summary>
/// An LMS parameter set: the LMS tree parameters paired with the LM-OTS parameters of its one-time keys.
/// Obtain instances via <see cref="LmsParameters.Create"/>.
/// </summary>
public partial class LmsParameters {
	/// <summary>Pair LMS tree parameters with the LM-OTS parameters of its one-time keys.</summary>
	/// <param name="sigParameters">the LMS tree parameters.</param>
	/// <param name="otsParameters">the LM-OTS one-time signature parameters.</param>
	/// <returns>the parameter set.</returns>
	/// <remarks>Throws <c>NullPointerException</c> if either argument is null.</remarks>
	public static LmsParameters Create(LMSigParameters sigParameters, LMOtsParameters otsParameters) {
		return new LmsParameters(sigParameters, otsParameters);
	}

	private readonly LMSigParameters lmSigParam;

	private readonly LMOtsParameters lmOTSParam;

	/// <remarks>
	/// Deprecated. Use <see cref="LmsParameters.Create"/>; this class is not intended to be subclassed
	/// and this constructor will be made private.
	/// </remarks>
	public LmsParameters(LMSigParameters lmSigParam, LMOtsParameters lmOTSParam) {
		if (lmSigParam == null) {
			throw new System.ArgumentNullException("lmSigParameters");
		}
		if (lmOTSParam == null) {
			throw new System.ArgumentNullException("lmOtsParameters");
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

	public virtual LMSigParameters LMSigParam {
		get {
			return lmSigParam;
		}
	}

	public virtual LMOtsParameters LMOTSParam {
		get {
			return lmOTSParam;
		}
	}

	/// <summary>
	/// The strength a key generator reports for this parameter set: the total number of
	/// message bytes' worth of one-time keys the tree carries (2^h keys of m bytes).
	/// </summary>
	internal static int CalculateStrength(LmsParameters lmsParameters) {
		if (lmsParameters == null) {
			throw new System.ArgumentNullException(null, "lmsParameters cannot be null");
		}
		LMSigParameters sigParameters = lmsParameters.LMSigParam;
		return (1 << sigParameters.H) * sigParameters.M;
	}
}
