namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using PublicKeyPacket = Org.BouncyCastle.Bcpg.PublicKeyPacket;

/*
 * Implementation provider for AEAD-based {@link PBESecretKeyEncryptor PBESecretKeyEncryptors}.
 */
public partial interface IAeadSecretKeyEncryptorBuilder {
	/*
	 * Build a new {@link PBESecretKeyEncryptor} using the given passphrase.
	 * Note: As the AEAD protection mechanism includes the public key packet of the key into the calculation,
	 * if the key you want to protect is supposed to be a subkey, you need to convert it to one <b>before</b>
	 * calling this method. See {@link org.bouncycastle.openpgp.PGPKeyPair#asSubkey(KeyFingerPrintCalculator)}.
	 *
	 * @param passphrase passphrase
	 * @param pubKey public primary or subkey packet
	 * @return encryptor using AEAD
	 */
	PbeSecretKeyEncryptor Build(char[] passphrase, PublicKeyPacket pubKey);
}

public sealed class IAeadSecretKeyEncryptorBuilderLambda(System.Func<char[], PublicKeyPacket, PbeSecretKeyEncryptor> body) : IAeadSecretKeyEncryptorBuilder {
	public PbeSecretKeyEncryptor Build(char[] a0, PublicKeyPacket a1) {
		return body(a0, a1);
	}
}
