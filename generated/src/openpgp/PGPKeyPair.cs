namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using PublicSubkeyPacket = Org.BouncyCastle.Bcpg.PublicSubkeyPacket;

/*
 * Class to hold an unlocked PGP key pair.
 * Note: the private key might be null, e.g. for PGP keys with external/removed private key material.
 */
public partial class PgpKeyPair {
	protected PgpPublicKey pub;

	protected PgpPrivateKey priv;

	// might be null!
	/*
	 * Create a key pair from a PGPPrivateKey and a PGPPublicKey.
	 *
	 * @param pub  the public key
	 * @param priv the private key
	 */
	public PgpKeyPair(PgpPublicKey pub, PgpPrivateKey priv) {
		this.pub = pub;
		this.priv = priv;
	}

	protected PgpKeyPair() {
	}

	/*
	 * Return the keyID associated with this key pair.
	 *
	 * @return keyID
	 */
	public virtual long KeyId {
		get {
			return pub.KeyId;
		}
	}

	/*
	 * Return the {@link KeyIdentifier} associated with the public key.
	 *
	 * @return key identifier
	 */
	public virtual KeyIdentifier GetKeyIdentifier() {
		return PublicKey.GetKeyIdentifier();
	}

	public virtual PgpPublicKey PublicKey {
		get {
			return pub;
		}
	}

	public virtual PgpPrivateKey PrivateKey {
		get {
			return priv;
		}
	}

	/*
	 * Return this PGP key pair as a subkey pair.
	 * The public and private key packets get reconstructed into subkey packets.
	 *
	 * @param fingerPrintCalculator for fingerprint calculations
	 * @return subkey pair
	 * @throws PGPException if a subkey packet cannot be constructed properly
	 */
	public virtual PgpKeyPair AsSubkey(IKeyFingerPrintCalculator fingerPrintCalculator) {
		if (pub.PublicKeyPacket is PublicSubkeyPacket) {
			return this;
			// is already subkey
		}
		// form subkey packet
		PublicSubkeyPacket pubSubPkt = new PublicSubkeyPacket(pub.Version, ((int)pub.Algorithm), Org.BouncyCastle.Sharpen.NetTypes.ToDate(pub.CreationTime), pub.PublicKeyPacket.Key);
		PgpPrivateKey privateKey = null;
		if (priv != null) {
			// reconstruct private key using public subkey packet
			privateKey = new PgpPrivateKey(pub.KeyId, pubSubPkt, priv.GetPrivateKeyDataPacket());
		}
		return new PgpKeyPair(new PgpPublicKey(pubSubPkt, fingerPrintCalculator), privateKey);
	}
}
