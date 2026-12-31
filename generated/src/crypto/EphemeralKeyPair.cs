namespace Org.BouncyCastle.Crypto;

using Org.BouncyCastle.Sharpen;

public partial class EphemeralKeyPair {
	private AsymmetricCipherKeyPair keyPair;

	private IKeyEncoder publicKeyEncoder;

	public EphemeralKeyPair(AsymmetricCipherKeyPair keyPair, IKeyEncoder publicKeyEncoder) {
		this.keyPair = keyPair;
		this.publicKeyEncoder = publicKeyEncoder;
	}

	public virtual AsymmetricCipherKeyPair KeyPair {
		get {
			return keyPair;
		}
	}

	public virtual byte[] EncodedPublicKey {
		get {
			return publicKeyEncoder.GetEncoded(keyPair.Public);
		}
	}
}
