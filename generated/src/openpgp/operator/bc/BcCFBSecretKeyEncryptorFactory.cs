namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using IHashAlgorithmTags = Org.BouncyCastle.Bcpg.IHashAlgorithmTags;
using IPbeSecretKeyEncryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.IPbeSecretKeyEncryptorFactory;
using IPgpDigestCalculator = Org.BouncyCastle.Bcpg.OpenPgp.IPgpDigestCalculator;
using PbeSecretKeyEncryptor = Org.BouncyCastle.Bcpg.OpenPgp.PbeSecretKeyEncryptor;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;

/*
 * Return a factory for {@link PBESecretKeyEncryptor} instances which protect the secret key material by deriving
 * a key-encryption-key using {@link org.bouncycastle.bcpg.S2K#SALTED_AND_ITERATED} S2K and apply
 * that key using {@link org.bouncycastle.bcpg.SecretKeyPacket#USAGE_SHA1} (CFB mode).
 * <p>
 * This particular factory derives a key-encryption-key via salted+iterated S2K derivation using SHA256
 * and uses AES256 for secret key protection.
 */
public partial class BcCfbSecretKeyEncryptorFactory : IPbeSecretKeyEncryptorFactory {
	private readonly int symmetricKeyAlgorithm;

	private readonly int iterationCount;

	public BcCfbSecretKeyEncryptorFactory(int symmetricKeyAlgorithm, int iterationCount) {
		this.symmetricKeyAlgorithm = symmetricKeyAlgorithm;
		this.iterationCount = iterationCount;
	}

	public virtual PbeSecretKeyEncryptor Build(char[] passphrase, PublicKeyPacket pubKeyPacket) {
		if (passphrase == null) {
			return null;
		}
		IPgpDigestCalculator checksumCalc;
		try {
			checksumCalc = (new BcPgpDigestCalculatorProvider()).Get(IHashAlgorithmTags.SHA256);
		}
		catch (PgpException e) {
			throw new Org.BouncyCastle.Sharpen.RuntimeException(Throwables.TextOf(e), e);
			// Does not happen in practice
		}
		return (new BcPbeSecretKeyEncryptorBuilder(symmetricKeyAlgorithm, checksumCalc, iterationCount)).Build(passphrase);
	}
}
