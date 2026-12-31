namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>
/// Parameters holder for private unified static/ephemeral agreement as described in NIST SP 800-56A.
/// </summary>
public partial class EcdhuPrivateParameters : ICipherParameters {
	private ECPrivateKeyParameters staticPrivateKey;

	private ECPrivateKeyParameters ephemeralPrivateKey;

	private ECPublicKeyParameters ephemeralPublicKey;

	public EcdhuPrivateParameters(ECPrivateKeyParameters staticPrivateKey, ECPrivateKeyParameters ephemeralPrivateKey) : this(staticPrivateKey, ephemeralPrivateKey, null) {
	}

	public EcdhuPrivateParameters(ECPrivateKeyParameters staticPrivateKey, ECPrivateKeyParameters ephemeralPrivateKey, ECPublicKeyParameters ephemeralPublicKey) {
		if (staticPrivateKey == null) {
			throw new System.ArgumentNullException(null, "staticPrivateKey cannot be null");
		}
		if (ephemeralPrivateKey == null) {
			throw new System.ArgumentNullException(null, "ephemeralPrivateKey cannot be null");
		}
		ECDomainParameters parameters = staticPrivateKey.Parameters;
		if (!parameters.Equals(ephemeralPrivateKey.Parameters)) {
			throw new System.ArgumentException("static and ephemeral private keys have different domain parameters");
		}
		if (ephemeralPublicKey == null) {
			ECPoint q = (new FixedPointCombMultiplier()).Multiply(parameters.G, ephemeralPrivateKey.D);
			ephemeralPublicKey = new ECPublicKeyParameters(q, parameters);
		}
		else if (!parameters.Equals(ephemeralPublicKey.Parameters)) {
			throw new System.ArgumentException("ephemeral public key has different domain parameters");
		}
		this.staticPrivateKey = staticPrivateKey;
		this.ephemeralPrivateKey = ephemeralPrivateKey;
		this.ephemeralPublicKey = ephemeralPublicKey;
	}

	public virtual ECPrivateKeyParameters StaticPrivateKey {
		get {
			return staticPrivateKey;
		}
	}

	public virtual ECPrivateKeyParameters EphemeralPrivateKey {
		get {
			return ephemeralPrivateKey;
		}
	}

	public virtual ECPublicKeyParameters EphemeralPublicKey {
		get {
			return ephemeralPublicKey;
		}
	}
}
