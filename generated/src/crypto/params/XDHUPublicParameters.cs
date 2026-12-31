namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>Parameters holder for public unified static/ephemeral agreement using Edwards Curves.</summary>
public partial class XdhuPublicParameters : ICipherParameters {
	private AsymmetricKeyParameter staticPublicKey;

	private AsymmetricKeyParameter ephemeralPublicKey;

	public XdhuPublicParameters(AsymmetricKeyParameter staticPublicKey, AsymmetricKeyParameter ephemeralPublicKey) {
		if (staticPublicKey == null) {
			throw new System.ArgumentNullException(null, "staticPublicKey cannot be null");
		}
		if (!(staticPublicKey is X448PublicKeyParameters || staticPublicKey is X25519PublicKeyParameters)) {
			throw new System.ArgumentException("only X25519 and X448 paramaters can be used");
		}
		if (ephemeralPublicKey == null) {
			throw new System.ArgumentNullException(null, "ephemeralPublicKey cannot be null");
		}
		if (!staticPublicKey.GetType().IsAssignableFrom(ephemeralPublicKey.GetType())) {
			throw new System.ArgumentException("static and ephemeral public keys have different domain parameters");
		}
		this.staticPublicKey = staticPublicKey;
		this.ephemeralPublicKey = ephemeralPublicKey;
	}

	public virtual AsymmetricKeyParameter StaticPublicKey {
		get {
			return staticPublicKey;
		}
	}

	public virtual AsymmetricKeyParameter EphemeralPublicKey {
		get {
			return ephemeralPublicKey;
		}
	}
}
