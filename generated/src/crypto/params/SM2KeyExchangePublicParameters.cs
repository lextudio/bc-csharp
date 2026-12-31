namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>
/// Public parameters for an SM2 key exchange. In this case the ephemeralPublicKey provides the random point used in the algorithm.
/// </summary>
public partial class SM2KeyExchangePublicParameters : ICipherParameters {
	private readonly ECPublicKeyParameters staticPublicKey;

	private readonly ECPublicKeyParameters ephemeralPublicKey;

	public SM2KeyExchangePublicParameters(ECPublicKeyParameters staticPublicKey, ECPublicKeyParameters ephemeralPublicKey) {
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
