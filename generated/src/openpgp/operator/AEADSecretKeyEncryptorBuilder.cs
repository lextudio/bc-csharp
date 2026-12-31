namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;

/// <summary>
/// Implementation provider for AEAD-based <see cref="PbeSecretKeyEncryptor">PBESecretKeyEncryptors</see>.
/// </summary>
public partial interface IAeadSecretKeyEncryptorBuilder {
	/// <summary>
	/// Build a new <see cref="PbeSecretKeyEncryptor"/> using the given passphrase.
	/// Note: As the AEAD protection mechanism includes the public key packet of the key into the calculation,
	/// if the key you want to protect is supposed to be a subkey, you need to convert it to one before
	/// calling this method. See <see cref="PgpKeyPair.AsSubkey"/>.
	/// </summary>
	/// <param name="passphrase">passphrase</param>
	/// <param name="pubKey">public primary or subkey packet</param>
	/// <returns>encryptor using AEAD</returns>
	PbeSecretKeyEncryptor Build(char[] passphrase, PublicKeyPacket pubKey);
}

public sealed class IAeadSecretKeyEncryptorBuilderLambda(System.Func<char[], PublicKeyPacket, PbeSecretKeyEncryptor> body) : IAeadSecretKeyEncryptorBuilder {
	public PbeSecretKeyEncryptor Build(char[] a0, PublicKeyPacket a1) {
		return body(a0, a1);
	}
}
