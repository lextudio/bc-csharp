namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using IBcpgKey = Org.BouncyCastle.Bcpg.IBcpgKey;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;

/*
 * general class to contain a private key for use with other openPGP
 * objects.
 */
public partial class PgpPrivateKey {
	private long keyID;

	private global::Org.BouncyCastle.Bcpg.PublicKeyPacket publicKeyPacket;

	private IBcpgKey privateKeyDataPacket;

	/*
	 * Base constructor.
	 *
	 * Create a PGPPrivateKey from a keyID and the associated public/private data packets needed
	 * to fully describe it.
	 *
	 * @param keyID keyID associated with the public key.
	 * @param publicKeyPacket the public key data packet to be associated with this private key.
	 * @param privateKeyDataPacket the private key data packet to be associate with this private key.
	 */
	public PgpPrivateKey(long keyID, global::Org.BouncyCastle.Bcpg.PublicKeyPacket publicKeyPacket, IBcpgKey privateKeyDataPacket) {
		this.keyID = keyID;
		this.publicKeyPacket = publicKeyPacket;
		this.privateKeyDataPacket = privateKeyDataPacket;
	}

	/*
	 * Return the keyID associated with the contained private key.
	 *
	 * @return long
	 */
	public virtual long KeyId {
		get {
			return keyID;
		}
	}

	public virtual KeyIdentifier GetKeyIdentifier(IKeyFingerPrintCalculator fingerprintCalculator) {
		byte[] fingerprint = fingerprintCalculator.CalculateFingerprint(publicKeyPacket);
		return new KeyIdentifier(fingerprint, global::Org.BouncyCastle.Bcpg.PublicKeyPacket.GetKeyID(publicKeyPacket, fingerprint));
	}

	/*
	 * Return the public key packet associated with this private key, if available.
	 *
	 * @return associated public key packet, null otherwise.
	 */
	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyPacket PublicKeyPacket {
		get {
			return publicKeyPacket;
		}
	}

	/*
	 * Return the private key packet associated with this private key, if available.
	 *
	 * @return associated private key packet, null otherwise.
	 */
	public virtual IBcpgKey GetPrivateKeyDataPacket() {
		return privateKeyDataPacket;
	}
}
