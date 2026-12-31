namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial class DhmqvPrivateParameters : ICipherParameters {
	private DHPrivateKeyParameters staticPrivateKey;

	private DHPrivateKeyParameters ephemeralPrivateKey;

	private DHPublicKeyParameters ephemeralPublicKey;

	public DhmqvPrivateParameters(DHPrivateKeyParameters staticPrivateKey, DHPrivateKeyParameters ephemeralPrivateKey) : this(staticPrivateKey, ephemeralPrivateKey, null) {
	}

	public DhmqvPrivateParameters(DHPrivateKeyParameters staticPrivateKey, DHPrivateKeyParameters ephemeralPrivateKey, DHPublicKeyParameters ephemeralPublicKey) {
		if (staticPrivateKey == null) {
			throw new System.ArgumentNullException(null, "staticPrivateKey cannot be null");
		}
		if (ephemeralPrivateKey == null) {
			throw new System.ArgumentNullException(null, "ephemeralPrivateKey cannot be null");
		}
		DHParameters parameters = staticPrivateKey.Parameters;
		if (!parameters.Equals(ephemeralPrivateKey.Parameters)) {
			throw new System.ArgumentException("Static and ephemeral private keys have different domain parameters");
		}
		if (ephemeralPublicKey == null) {
			ephemeralPublicKey = new DHPublicKeyParameters(parameters.G.ModPow(ephemeralPrivateKey.X, parameters.P), parameters);
		}
		else if (!parameters.Equals(ephemeralPublicKey.Parameters)) {
			throw new System.ArgumentException("Ephemeral public key has different domain parameters");
		}
		this.staticPrivateKey = staticPrivateKey;
		this.ephemeralPrivateKey = ephemeralPrivateKey;
		this.ephemeralPublicKey = ephemeralPublicKey;
	}

	public virtual DHPrivateKeyParameters StaticPrivateKey {
		get {
			return staticPrivateKey;
		}
	}

	public virtual DHPrivateKeyParameters EphemeralPrivateKey {
		get {
			return ephemeralPrivateKey;
		}
	}

	public virtual DHPublicKeyParameters EphemeralPublicKey {
		get {
			return ephemeralPublicKey;
		}
	}
}
