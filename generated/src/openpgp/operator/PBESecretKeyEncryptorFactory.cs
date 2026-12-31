namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;

/// <summary>
/// Factory class for password-based secret key encryptors.
/// A concrete implementation of this class can not only choose the cryptographic backend (e.g. BC, JCA/JCE),
/// but also, whether to use AEAD (RFC9580) or classic CFB (RFC4880).
/// </summary>
public partial interface IPbeSecretKeyEncryptorFactory {
	/// <summary>
	/// Build a new <see cref="PbeSecretKeyEncryptor"/> instance from the given passphrase and public key packet.
	/// </summary>
	/// <param name="passphrase">passphrase</param>
	/// <param name="pubKeyPacket">public-key packet of the key to protect (needed for AEAD)</param>
	/// <returns>key encryptor</returns>
	PbeSecretKeyEncryptor Build(char[] passphrase, PublicKeyPacket pubKeyPacket);
}

public sealed class IPbeSecretKeyEncryptorFactoryLambda(System.Func<char[], PublicKeyPacket, PbeSecretKeyEncryptor> body) : IPbeSecretKeyEncryptorFactory {
	public PbeSecretKeyEncryptor Build(char[] a0, PublicKeyPacket a1) {
		return body(a0, a1);
	}
}
