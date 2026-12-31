namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>Parameters holder for static/ephemeral agreement as described in NIST SP 800-56A.</summary>
public partial class DhuPublicParameters : ICipherParameters {
	private DHPublicKeyParameters staticPublicKey;

	private DHPublicKeyParameters ephemeralPublicKey;

	public DhuPublicParameters(DHPublicKeyParameters staticPublicKey, DHPublicKeyParameters ephemeralPublicKey) {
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
