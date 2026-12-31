namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>
/// Parameters holder for public unified static/ephemeral agreement as described in NIST SP 800-56A using EC DH/CDH.
/// </summary>
public partial class EcdhuPublicParameters : ICipherParameters {
	private ECPublicKeyParameters staticPublicKey;

	private ECPublicKeyParameters ephemeralPublicKey;

	public EcdhuPublicParameters(ECPublicKeyParameters staticPublicKey, ECPublicKeyParameters ephemeralPublicKey) {
		if (staticPublicKey == null) {
			throw new System.ArgumentNullException(null, "staticPublicKey cannot be null");
		}
		if (ephemeralPublicKey == null) {
			throw new System.ArgumentNullException(null, "ephemeralPublicKey cannot be null");
		}
		if (!staticPublicKey.Parameters.Equals(ephemeralPublicKey.Parameters)) {
			throw new System.ArgumentException("static and ephemeral public keys have different domain parameters");
		}
		this.staticPublicKey = staticPublicKey;
		this.ephemeralPublicKey = ephemeralPublicKey;
	}

	public virtual ECPublicKeyParameters StaticPublicKey {
		get {
			return staticPublicKey;
		}
	}

	public virtual ECPublicKeyParameters EphemeralPublicKey {
		get {
			return ephemeralPublicKey;
		}
	}
}
