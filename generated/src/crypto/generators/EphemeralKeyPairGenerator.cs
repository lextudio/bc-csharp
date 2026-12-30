namespace Org.BouncyCastle.Crypto.Generators;

using Org.BouncyCastle.Sharpen;
using AsymmetricCipherKeyPair = Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair;
using EphemeralKeyPair = Org.BouncyCastle.Crypto.EphemeralKeyPair;
using IAsymmetricCipherKeyPairGenerator = Org.BouncyCastle.Crypto.IAsymmetricCipherKeyPairGenerator;
using IKeyEncoder = Org.BouncyCastle.Crypto.IKeyEncoder;

public partial class EphemeralKeyPairGenerator {
	private IAsymmetricCipherKeyPairGenerator gen;

	private IKeyEncoder keyEncoder;

	public EphemeralKeyPairGenerator(IAsymmetricCipherKeyPairGenerator gen, IKeyEncoder keyEncoder) {
		this.gen = gen;
		this.keyEncoder = keyEncoder;
	}

	public virtual EphemeralKeyPair Generate() {
		AsymmetricCipherKeyPair eph = gen.GenerateKeyPair();
		// Encode the ephemeral public key
		return new EphemeralKeyPair(eph, keyEncoder);
	}
}
