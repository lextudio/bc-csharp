namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

public partial class DhmqvPublicParameters : ICipherParameters {
	private DHPublicKeyParameters staticPublicKey;

	private DHPublicKeyParameters ephemeralPublicKey;

	public DhmqvPublicParameters(DHPublicKeyParameters staticPublicKey, DHPublicKeyParameters ephemeralPublicKey) {
		if (staticPublicKey == null) {
			throw new System.ArgumentNullException(null, "staticPublicKey cannot be null");
		}
		if (ephemeralPublicKey == null) {
			throw new System.ArgumentNullException(null, "ephemeralPublicKey cannot be null");
		}
		if (!staticPublicKey.Parameters.Equals(ephemeralPublicKey.Parameters)) {
			throw new System.ArgumentException("Static and ephemeral public keys have different domain parameters");
		}
		this.staticPublicKey = staticPublicKey;
		this.ephemeralPublicKey = ephemeralPublicKey;
	}

	public virtual DHPublicKeyParameters StaticPublicKey {
		get {
			return staticPublicKey;
		}
	}

	public virtual DHPublicKeyParameters EphemeralPublicKey {
		get {
			return ephemeralPublicKey;
		}
	}
}
