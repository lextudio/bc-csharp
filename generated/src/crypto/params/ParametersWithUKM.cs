namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>Wrapper class for parameters which include User Keying Material (UKM).</summary>
/// <remarks>
/// Combined with a <see cref="ParametersWithRandom"/>, this goes on the outside:
/// <c>ParametersWithUKM(ParametersWithRandom(key))</c>. The UKM is consumed by the wrap engine or key
/// agreement, and anything inside it is passed on.
/// </remarks>
public partial class ParametersWithUkm : ICipherParameters {
	private byte[] ukm;

	private ICipherParameters parameters;

	public ParametersWithUkm(ICipherParameters parameters, byte[] ukm) : this(parameters, ukm, 0, ukm.Length) {
	}

	public ParametersWithUkm(ICipherParameters parameters, byte[] ukm, int ukmOff, int ukmLen) {
		this.ukm = new byte[ukmLen];
		this.parameters = parameters;
		JavaSystem.Arraycopy(ukm, ukmOff, this.ukm, 0, ukmLen);
	}

	public virtual byte[] Ukm {
		get {
			return ukm;
		}
	}

	public virtual ICipherParameters Parameters {
		get {
			return parameters;
		}
	}
}
