namespace Org.BouncyCastle.Pqc.Crypto.Xwing;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using MLKemPrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPrivateKeyParameters;
using MLKemPublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.MLKemPublicKeyParameters;
using X25519PrivateKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PrivateKeyParameters;
using X25519PublicKeyParameters = Org.BouncyCastle.Crypto.Parameters.X25519PublicKeyParameters;

public partial class XWingPrivateKeyParameters : XWingKeyParameters, Destroyable {
	private readonly byte[] seed;

	private readonly MLKemPrivateKeyParameters kyberPrivateKey;

	private readonly X25519PrivateKeyParameters xdhPrivateKey;

	private readonly MLKemPublicKeyParameters kyberPublicKey;

	private readonly X25519PublicKeyParameters xdhPublicKey;

	private volatile bool destroyed;

	public XWingPrivateKeyParameters(byte[] seed, MLKemPrivateKeyParameters kyberPrivateKey, X25519PrivateKeyParameters xdhPrivateKey, MLKemPublicKeyParameters kyberPublicKey, X25519PublicKeyParameters xdhPublicKey) : base(true) {
		this.seed = Arrays.Clone(seed);
		this.kyberPrivateKey = kyberPrivateKey;
		this.xdhPrivateKey = xdhPrivateKey;
		this.kyberPublicKey = kyberPublicKey;
		this.xdhPublicKey = xdhPublicKey;
	}

	public XWingPrivateKeyParameters(byte[] seed) : base(true) {
		XWingPrivateKeyParameters key = (XWingPrivateKeyParameters)XWingKeyPairGenerator.GenKeyPair(seed).Private;
		this.seed = key.seed;
		this.kyberPrivateKey = key.kyberPrivateKey;
		this.xdhPrivateKey = key.xdhPrivateKey;
		this.kyberPublicKey = key.kyberPublicKey;
		this.xdhPublicKey = key.xdhPublicKey;
	}

	public virtual byte[] Seed {
		get {
			return CloneSeed();
		}
	}

	/// <summary>Return the encapsulation key this decapsulation key expands to.</summary>
	/// <value>the matching public key parameters.</value>
	public virtual XWingPublicKeyParameters PublicKeyParameters {
		get {
			return new XWingPublicKeyParameters(kyberPublicKey, xdhPublicKey);
		}
	}

	internal virtual MLKemPrivateKeyParameters GetKyberPrivateKey() {
		return kyberPrivateKey;
	}

	internal virtual MLKemPublicKeyParameters GetKyberPublicKey() {
		return kyberPublicKey;
	}

	internal virtual X25519PrivateKeyParameters GetXDHPrivateKey() {
		return xdhPrivateKey;
	}

	internal virtual X25519PublicKeyParameters GetXDHPublicKey() {
		return xdhPublicKey;
	}

	public virtual byte[] Encoded {
		get {
			return CloneSeed();
		}
	}

	/// <summary>
	/// Zeroize the seed and destroy the ML-KEM and X25519 component keys. The public key remains
	/// available; the seed accessors and decapsulation throw <c>IllegalStateException</c> afterwards.
	/// </summary>
	public virtual void Destroy() {
		lock (this) {
			if (!destroyed) {
				destroyed = true;
				Arrays.Clear(seed);
				kyberPrivateKey.Destroy();
				xdhPrivateKey.Destroy();
			}
		}
	}

	public virtual bool IsDestroyed() {
		return destroyed;
	}

	private byte[] CloneSeed() {
		byte[] rv = Arrays.Clone(seed);
		if (destroyed) {
			throw new System.InvalidOperationException("key destroyed");
		}
		return rv;
	}
}
