namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using IAeadAlgorithmTags = Org.BouncyCastle.Bcpg.IAeadAlgorithmTags;
using IPbeSecretKeyEncryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.IPbeSecretKeyEncryptorFactory;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using PbeSecretKeyEncryptor = Org.BouncyCastle.Bcpg.OpenPgp.PbeSecretKeyEncryptor;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using S2k = Org.BouncyCastle.Bcpg.S2k;

/*
 * Return a factory for {@link PBESecretKeyEncryptor} instances which protect the secret key material by deriving
 * a key-encryption-key using {@link org.bouncycastle.bcpg.S2K#ARGON_2} S2K and apply
 * that key using {@link org.bouncycastle.bcpg.SecretKeyPacket#USAGE_AEAD}.
 * <p>
 * This particular factory uses OCB + AES256 for secret key protection and requires 64MiB of RAM
 * for the Argon2 key derivation (see {@link S2K.Argon2Params#memoryConstrainedParameters()}).
 */
public partial class BcAeadSecretKeyEncryptorFactory : IPbeSecretKeyEncryptorFactory {
	public virtual PbeSecretKeyEncryptor Build(char[] passphrase, PublicKeyPacket pubKeyPacket) {
		if (passphrase == null) {
			return null;
		}
		return (new BcAeadSecretKeyEncryptorBuilder(IAeadAlgorithmTags.OCB, ISymmetricKeyAlgorithmTags.AES_256, S2k.Argon2Params.MemoryConstrainedParameters())).Build(passphrase, pubKeyPacket);
	}
}
