namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * basic packet for a PGP secret key
 */
public partial class SecretSubkeyPacket : SecretKeyPacket {
	/*
	 * Parse a secret subkey packet from an input stream.
	 *
	 * @param in input stream
	 * @throws IOException
	 */
	internal SecretSubkeyPacket(BcpgInputStream @in) : this(@in, false) {
	}

	internal SecretSubkeyPacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.SECRET_SUBKEY, @in, newPacketFormat) {
	}

	/*
	 * Create a SecretSubkeyPacket which has external private key material.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/draft-ietf-openpgp-external-secrets/">
	 *     OpenPGP External Secret Keys</a>
	 *
	 * @param publicKeyPacket public key material
	 * @param locatorHints optional external key locator hints
	 */
	public SecretSubkeyPacket(PublicSubkeyPacket publicKeyPacket, byte[] locatorHints) : base(IPacketTags.SECRET_SUBKEY, publicKeyPacket, locatorHints) {
	}

	/*
	 * Create a secret subkey packet.
	 * If the encryption algorithm is NOT {@link SymmetricKeyAlgorithmTags#NULL},
	 * the {@link #USAGE_SHA1} will be used as S2K usage, otherwise the key will be
	 * unencrypted ({@link #USAGE_NONE}).
	 *
	 * @param pubKeyPacket public subkey packet
	 * @param encAlgorithm encryption algorithm
	 * @param s2k          s2k identifier
	 * @param iv           optional iv for the encryption algorithm
	 * @param secKeyData   secret key data
	 */
	public SecretSubkeyPacket(global::Org.BouncyCastle.Bcpg.PublicKeyPacket pubKeyPacket, global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] iv, byte[] secKeyData) : base(IPacketTags.SECRET_SUBKEY, pubKeyPacket, ((int)encAlgorithm), s2k, iv, secKeyData) {
		int encAlgorithm_ = ((int)encAlgorithm);
	}

	/*
	 * Create a secret subkey packet.
	 *
	 * @param pubKeyPacket public subkey packet
	 * @param encAlgorithm encryption algorithm
	 * @param s2kUsage     s2k usage
	 * @param s2k          s2k identifier
	 * @param iv           optional iv for the encryption algorithm
	 * @param secKeyData   secret key data
	 */
	public SecretSubkeyPacket(global::Org.BouncyCastle.Bcpg.PublicKeyPacket pubKeyPacket, global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, int s2kUsage, global::Org.BouncyCastle.Bcpg.S2k s2k, byte[] iv, byte[] secKeyData) : this(pubKeyPacket, (global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag)(((int)encAlgorithm)), (global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag)(0), s2kUsage, s2k, iv, secKeyData) {
		int encAlgorithm_ = ((int)encAlgorithm);
	}

	/*
	 * Create a secret subkey packet.
	 *
	 * @param pubKeyPacket  public subkey packet
	 * @param encAlgorithm  encryption algorithm
	 * @param aeadAlgorithm aead algorithm
	 * @param s2kUsage      s2k usage
	 * @param s2K           s2k identifier
	 * @param iv            optional iv for the AEAD algorithm or encryption algorithm
	 * @param secKeyData    secret key data
	 */
	public SecretSubkeyPacket(global::Org.BouncyCastle.Bcpg.PublicKeyPacket pubKeyPacket, global::Org.BouncyCastle.Bcpg.SymmetricKeyAlgorithmTag encAlgorithm, global::Org.BouncyCastle.Bcpg.AeadAlgorithmTag aeadAlgorithm, int s2kUsage, global::Org.BouncyCastle.Bcpg.S2k s2K, byte[] iv, byte[] secKeyData) : base(IPacketTags.SECRET_SUBKEY, pubKeyPacket, ((int)encAlgorithm), ((int)aeadAlgorithm), s2kUsage, s2K, iv, secKeyData) {
		int encAlgorithm_ = ((int)encAlgorithm);
		int aeadAlgorithm_ = ((int)aeadAlgorithm);
	}
}
