namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using ICipherParameters = Org.BouncyCastle.Crypto.ICipherParameters;

/// <summary>Parameters holder for private unified static/ephemeral agreement using Edwards Curves.</summary>
public partial class XdhuPrivateParameters : ICipherParameters {
	private AsymmetricKeyParameter staticPrivateKey;

	private AsymmetricKeyParameter ephemeralPrivateKey;

	private AsymmetricKeyParameter ephemeralPublicKey;

	public XdhuPrivateParameters(AsymmetricKeyParameter staticPrivateKey, AsymmetricKeyParameter ephemeralPrivateKey) : this(staticPrivateKey, ephemeralPrivateKey, null) {
	}

	public XdhuPrivateParameters(AsymmetricKeyParameter staticPrivateKey, AsymmetricKeyParameter ephemeralPrivateKey, AsymmetricKeyParameter ephemeralPublicKey) {
		if (staticPrivateKey == null) {
			throw new System.ArgumentNullException(null, "staticPrivateKey cannot be null");
		}
		if (!(staticPrivateKey is X448PrivateKeyParameters || staticPrivateKey is X25519PrivateKeyParameters)) {
			throw new System.ArgumentException("only X25519 and X448 paramaters can be used");
		}
		if (ephemeralPrivateKey == null) {
			throw new System.ArgumentNullException(null, "ephemeralPrivateKey cannot be null");
		}
		if (!staticPrivateKey.GetType().IsAssignableFrom(ephemeralPrivateKey.GetType())) {
			throw new System.ArgumentException("static and ephemeral private keys have different domain parameters");
		}
		if (ephemeralPublicKey == null) {
			if (ephemeralPrivateKey is X448PrivateKeyParameters) {
				ephemeralPublicKey = ((X448PrivateKeyParameters)ephemeralPrivateKey).GeneratePublicKey();
			}
			else {
				ephemeralPublicKey = ((X25519PrivateKeyParameters)ephemeralPrivateKey).GeneratePublicKey();
			}
		}
		else {
			if (ephemeralPublicKey is X448PublicKeyParameters && !(staticPrivateKey is X448PrivateKeyParameters)) {
				throw new System.ArgumentException("ephemeral public key has different domain parameters");
			}
			if (ephemeralPublicKey is X25519PublicKeyParameters && !(staticPrivateKey is X25519PrivateKeyParameters)) {
				throw new System.ArgumentException("ephemeral public key has different domain parameters");
			}
		}
		this.staticPrivateKey = staticPrivateKey;
		this.ephemeralPrivateKey = ephemeralPrivateKey;
		this.ephemeralPublicKey = ephemeralPublicKey;
	}

	public virtual AsymmetricKeyParameter StaticPrivateKey {
		get {
			return staticPrivateKey;
		}
	}

	public virtual AsymmetricKeyParameter EphemeralPrivateKey {
		get {
			return ephemeralPrivateKey;
		}
	}

	public virtual AsymmetricKeyParameter EphemeralPublicKey {
		get {
			return ephemeralPublicKey;
		}
	}
}
