namespace Org.BouncyCastle.Math.EC.Endo;

using Org.BouncyCastle.Sharpen;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

public partial class GlvTypeAParameters {
	protected readonly BigInteger m_i;

	protected readonly BigInteger m_lambda;

	protected readonly ScalarSplitParameters m_splitParams;

	public GlvTypeAParameters(BigInteger i, BigInteger lambda, ScalarSplitParameters splitParams) {
		this.m_i = i;
		this.m_lambda = lambda;
		this.m_splitParams = splitParams;
	}

	public virtual BigInteger I {
		get {
			return m_i;
		}
	}

	public virtual BigInteger Lambda {
		get {
			return m_lambda;
		}
	}

	public virtual ScalarSplitParameters SplitParams {
		get {
			return m_splitParams;
		}
	}
}
