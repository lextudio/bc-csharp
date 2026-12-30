namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/*
 * Wrapper class for parameters which include User Keying Material (UKM).
 * <p>
 * Combined with a {@link ParametersWithRandom}, this goes on the outside:
 * {@code ParametersWithUKM(ParametersWithRandom(key))}. The UKM is consumed by the wrap engine or key
 * agreement, and anything inside it is passed on.
 */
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

	public virtual byte[] GetUkm() {
		return ukm;
	}

	public virtual ICipherParameters Parameters {
		get {
			return parameters;
		}
	}
}
