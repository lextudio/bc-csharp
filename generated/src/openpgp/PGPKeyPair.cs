namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;
using PublicSubkeyPacket = Org.BouncyCastle.Bcpg.PublicSubkeyPacket;

/// <summary>
/// Class to hold an unlocked PGP key pair.
/// Note: the private key might be null, e.g. for PGP keys with external/removed private key material.
/// </summary>
public partial class PgpKeyPair {
	protected PgpPublicKey pub;

	protected PgpPrivateKey priv;

	// might be null!
	/// <summary>Create a key pair from a PGPPrivateKey and a PGPPublicKey.</summary>
	/// <param name="pub">the public key</param>
	/// <param name="priv">the private key</param>
	public PgpKeyPair(PgpPublicKey pub, PgpPrivateKey priv) {
		this.pub = pub;
		this.priv = priv;
	}

	protected PgpKeyPair() {
	}

	/// <summary>Return the keyID associated with this key pair.</summary>
	/// <returns>keyID</returns>
	public virtual long KeyId {
		get {
			return pub.KeyId;
		}
	}

	/// <summary>Return the <see cref="KeyIdentifier"/> associated with the public key.</summary>
	/// <value>key identifier</value>
	public virtual KeyIdentifier KeyIdentifier {
		get {
			return PublicKey.GetKeyIdentifier();
		}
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

	/// <summary>
	/// Return this PGP key pair as a subkey pair.
	/// The public and private key packets get reconstructed into subkey packets.
	/// </summary>
	/// <param name="fingerPrintCalculator">for fingerprint calculations</param>
	/// <returns>subkey pair</returns>
	/// <exception cref="PgpException">if a subkey packet cannot be constructed properly</exception>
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
			privateKey = new PgpPrivateKey(pub.KeyId, pubSubPkt, priv.PrivateKeyDataPacket);
		}
		return new PgpKeyPair(new PgpPublicKey(pubSubPkt, fingerPrintCalculator), privateKey);
	}
}
