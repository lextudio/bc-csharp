namespace Org.BouncyCastle.Bcpg.OpenPgp.Bc;

using Org.BouncyCastle.Sharpen;
using IAeadAlgorithmTags = Org.BouncyCastle.Bcpg.IAeadAlgorithmTags;
using IPbeSecretKeyEncryptorFactory = Org.BouncyCastle.Bcpg.OpenPgp.IPbeSecretKeyEncryptorFactory;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using PbeSecretKeyEncryptor = Org.BouncyCastle.Bcpg.OpenPgp.PbeSecretKeyEncryptor;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;
using S2k = Org.BouncyCastle.Bcpg.S2k;
using SecretKeyPacket = Org.BouncyCastle.Bcpg.SecretKeyPacket;

/// <summary>
/// Return a factory for <see cref="PbeSecretKeyEncryptor"/> instances which protect the secret key material by deriving
/// a key-encryption-key using <see cref="S2k.Argon2"/> S2K and apply
/// that key using <see cref="SecretKeyPacket.UsageAead"/>.
/// </summary>
/// <remarks>
/// This particular factory uses OCB + AES256 for secret key protection and requires 64MiB of RAM
/// for the Argon2 key derivation (see <see cref="S2k.Argon2Params.MemoryConstrainedParameters"/>).
/// </remarks>
public partial class BcAeadSecretKeyEncryptorFactory : IPbeSecretKeyEncryptorFactory {
	public virtual PbeSecretKeyEncryptor Build(char[] passphrase, PublicKeyPacket pubKeyPacket) {
		if (passphrase == null) {
			return null;
		}
		return (new BcAeadSecretKeyEncryptorBuilder(IAeadAlgorithmTags.Ocb, ISymmetricKeyAlgorithmTags.Aes256, S2k.Argon2Params.MemoryConstrainedParameters())).Build(passphrase, pubKeyPacket);
	}
}
