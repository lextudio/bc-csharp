namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using IECMultiplier = Org.BouncyCastle.Math.EC.Multiplier.IECMultiplier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;
using FixedPointCombMultiplier = Org.BouncyCastle.Math.EC.Multiplier.FixedPointCombMultiplier;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>
/// Private parameters for an SM2 key exchange. The ephemeralPrivateKey is used to calculate the random point used in the algorithm.
/// </summary>
public partial class SM2KeyExchangePrivateParameters : ICipherParameters {
	private readonly bool initiator;

	private readonly ECPrivateKeyParameters staticPrivateKey;

	private readonly ECPoint staticPublicPoint;

	private readonly ECPrivateKeyParameters ephemeralPrivateKey;

	private readonly ECPoint ephemeralPublicPoint;

	public SM2KeyExchangePrivateParameters(bool initiator, ECPrivateKeyParameters staticPrivateKey, ECPrivateKeyParameters ephemeralPrivateKey) {
		if (staticPrivateKey == null) {
			throw new System.ArgumentNullException(null, "staticPrivateKey cannot be null");
		}
		if (ephemeralPrivateKey == null) {
			throw new System.ArgumentNullException(null, "ephemeralPrivateKey cannot be null");
		}
		ECDomainParameters parameters = staticPrivateKey.Parameters;
		if (!parameters.Equals(ephemeralPrivateKey.Parameters)) {
			throw new System.ArgumentException("Static and ephemeral private keys have different domain parameters");
		}
		IECMultiplier m = new FixedPointCombMultiplier();
		this.initiator = initiator;
		this.staticPrivateKey = staticPrivateKey;
		this.staticPublicPoint = m.Multiply(parameters.G, staticPrivateKey.D).Normalize();
		this.ephemeralPrivateKey = ephemeralPrivateKey;
		this.ephemeralPublicPoint = m.Multiply(parameters.G, ephemeralPrivateKey.D).Normalize();
	}

	public virtual bool IsInitiator {
		get {
			return initiator;
		}
	}

	public virtual ECPrivateKeyParameters StaticPrivateKey {
		get {
			return staticPrivateKey;
		}
	}

	public virtual ECPoint StaticPublicPoint {
		get {
			return staticPublicPoint;
		}
	}

	public virtual ECPrivateKeyParameters EphemeralPrivateKey {
		get {
			return ephemeralPrivateKey;
		}
	}

	public virtual ECPoint EphemeralPublicPoint {
		get {
			return ephemeralPublicPoint;
		}
	}
}
