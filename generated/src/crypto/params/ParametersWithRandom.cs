namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using CryptoServicesRegistrar = Org.BouncyCastle.Crypto.CryptoServicesRegistrar;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;

public partial class ParametersWithRandom : ICipherParameters {
	private SecureRandom random;

	private ICipherParameters parameters;

	public ParametersWithRandom(ICipherParameters parameters, SecureRandom random) {
		this.random = CryptoServicesRegistrar.GetSecureRandom(random);
		this.parameters = parameters;
	}

	public ParametersWithRandom(ICipherParameters parameters) : this(parameters, null) {
	}

	public virtual SecureRandom Random {
		get {
			return random;
		}
	}

	public virtual ICipherParameters Parameters {
		get {
			return parameters;
		}
	}
}
