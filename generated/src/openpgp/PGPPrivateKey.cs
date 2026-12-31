namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using IBcpgKey = Org.BouncyCastle.Bcpg.IBcpgKey;
using KeyIdentifier = Org.BouncyCastle.Bcpg.KeyIdentifier;

/// <summary>
/// general class to contain a private key for use with other openPGP
/// objects.
/// </summary>
public partial class PgpPrivateKey {
	private long keyID;

	private global::Org.BouncyCastle.Bcpg.PublicKeyPacket publicKeyPacket;

	private IBcpgKey privateKeyDataPacket;

	/// <summary>
	/// Base constructor.
	///
	/// Create a PGPPrivateKey from a keyID and the associated public/private data packets needed
	/// to fully describe it.
	/// </summary>
	/// <param name="keyID">keyID associated with the public key.</param>
	/// <param name="publicKeyPacket">the public key data packet to be associated with this private key.</param>
	/// <param name="privateKeyDataPacket">the private key data packet to be associate with this private key.</param>
	public PgpPrivateKey(long keyID, global::Org.BouncyCastle.Bcpg.PublicKeyPacket publicKeyPacket, IBcpgKey privateKeyDataPacket) {
		this.keyID = keyID;
		this.publicKeyPacket = publicKeyPacket;
		this.privateKeyDataPacket = privateKeyDataPacket;
	}

	/// <summary>Return the keyID associated with the contained private key.</summary>
	/// <returns>long</returns>
	public virtual long KeyId {
		get {
			return keyID;
		}
	}

	public virtual KeyIdentifier GetKeyIdentifier(IKeyFingerPrintCalculator fingerprintCalculator) {
		byte[] fingerprint = fingerprintCalculator.CalculateFingerprint(publicKeyPacket);
		return new KeyIdentifier(fingerprint, global::Org.BouncyCastle.Bcpg.PublicKeyPacket.GetKeyID(publicKeyPacket, fingerprint));
	}

	/// <summary>Return the public key packet associated with this private key, if available.</summary>
	/// <returns>associated public key packet, null otherwise.</returns>
	public virtual global::Org.BouncyCastle.Bcpg.PublicKeyPacket PublicKeyPacket {
		get {
			return publicKeyPacket;
		}
	}

	/// <summary>Return the private key packet associated with this private key, if available.</summary>
	/// <value>associated private key packet, null otherwise.</value>
	public virtual IBcpgKey PrivateKeyDataPacket {
		get {
			return privateKeyDataPacket;
		}
	}
}
