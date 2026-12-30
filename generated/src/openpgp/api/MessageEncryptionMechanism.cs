namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using IAeadAlgorithmTags = Org.BouncyCastle.Bcpg.IAeadAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using PreferredAeadCiphersuites = Org.BouncyCastle.Bcpg.Sig.PreferredAeadCiphersuites;

/*
 * Encryption mode (SEIPDv1 / SEIPDv2 / OED) and algorithms.
 */
public partial class MessageEncryptionMechanism {
	private readonly EncryptedDataPacketType mode;

	private readonly int symmetricKeyAlgorithm;

	private readonly int aeadAlgorithm;

	/*
	 * Create a {@link MessageEncryptionMechanism} tuple.
	 *
	 * @param mode                  encryption mode (packet type)
	 * @param symmetricKeyAlgorithm symmetric key algorithm for message encryption
	 * @param aeadAlgorithm         aead algorithm for message encryption
	 */
	private MessageEncryptionMechanism(EncryptedDataPacketType mode, int symmetricKeyAlgorithm, int aeadAlgorithm) {
		this.mode = mode;
		this.symmetricKeyAlgorithm = symmetricKeyAlgorithm;
		this.aeadAlgorithm = aeadAlgorithm;
	}

	/*
	 * Return the encryption mode (packet type) the message will use, or null where it will not be
	 * encrypted at all - see {@link #unencrypted()}, which a sign-only message uses. Test with
	 * {@link #isEncrypted()} before switching on the result.
	 *
	 * @return encryption mode, null if unencrypted
	 */
	public virtual EncryptedDataPacketType GetMode() {
		return mode;
	}

	public virtual int GetSymmetricKeyAlgorithm() {
		return symmetricKeyAlgorithm;
	}

	public virtual int GetAeadAlgorithm() {
		return aeadAlgorithm;
	}

	/*
	 * The data will not be encrypted.
	 * Useful for sign-only operations.
	 *
	 * @return unencrypted encryption setup
	 */
	public static MessageEncryptionMechanism Unencrypted() {
		int none = 0;
		return new MessageEncryptionMechanism(null, ISymmetricKeyAlgorithmTags.NULL, none);
	}

	public static MessageEncryptionMechanism LegacyEncryptedNonIntegrityProtected(int symmetricKeyAlgorithm) {
		int none = 0;
		return new MessageEncryptionMechanism(EncryptedDataPacketType.SED, symmetricKeyAlgorithm, none);
	}

	/*
	 * The data will be encrypted and integrity protected using a SEIPDv1 packet.
	 *
	 * @param symmetricKeyAlgorithm symmetric cipher algorithm for message encryption
	 * @return sym. enc. integrity protected encryption setup
	 */
	public static MessageEncryptionMechanism IntegrityProtected(int symmetricKeyAlgorithm) {
		int none = 0;
		return new MessageEncryptionMechanism(EncryptedDataPacketType.SEIPDv1, symmetricKeyAlgorithm, none);
	}

	/*
	 * The data will be OCB-encrypted as specified by the non-standard LibrePGP document.
	 *
	 * @param symmetricKeyAlgorithm symmetric key algorithm which will be combined with OCB to form
	 *                              an OCB-encrypted data packet
	 * @return LibrePGP OCB encryption setup
	 */
	public static MessageEncryptionMechanism LibrePgp(int symmetricKeyAlgorithm) {
		return new MessageEncryptionMechanism(EncryptedDataPacketType.LIBREPGP_OED, symmetricKeyAlgorithm, IAeadAlgorithmTags.OCB);
	}

	/*
	 * The data will be AEAD-encrypted using the method described in RFC9580.
	 *
	 * @param symmetricKeyAlgorithm symmetric cipher algorithm
	 * @param aeadAlgorithm         AEAD algorithm
	 * @return AEAD encryption setup
	 */
	public static MessageEncryptionMechanism Aead(int symmetricKeyAlgorithm, int aeadAlgorithm) {
		return new MessageEncryptionMechanism(EncryptedDataPacketType.SEIPDv2, symmetricKeyAlgorithm, aeadAlgorithm);
	}

	public static MessageEncryptionMechanism Aead(PreferredAeadCiphersuites.Combination combination) {
		return Aead(combination.GetSymmetricAlgorithm(), combination.GetAeadAlgorithm());
	}

	/*
	 * Return true, if the message will be encrypted.
	 *
	 * @return is encrypted
	 */
	public virtual bool IsEncrypted() {
		return symmetricKeyAlgorithm != ISymmetricKeyAlgorithmTags.NULL;
	}

	public override int GetHashCode() {
		// an unencrypted mechanism has no mode
		return (mode == null ? 0 : mode.GetHashCode()) + 13 * symmetricKeyAlgorithm + 17 * aeadAlgorithm;
	}

	public override bool Equals(object obj) {
		if (obj == null) {
			return false;
		}
		if ((object)this == (object)obj) {
			return true;
		}
		if (!(obj is MessageEncryptionMechanism)) {
			return false;
		}
		MessageEncryptionMechanism m = (MessageEncryptionMechanism)obj;
		return GetMode() == m.GetMode() && GetSymmetricKeyAlgorithm() == m.GetSymmetricKeyAlgorithm() && GetAeadAlgorithm() == m.GetAeadAlgorithm();
	}

	public override string ToString() {
		if (mode == null) {
			return "unencrypted";
		}
		string @out = mode.Name() + "[cipher: " + symmetricKeyAlgorithm;
		if (mode == EncryptedDataPacketType.SEIPDv2 || mode == EncryptedDataPacketType.LIBREPGP_OED) {
			@out += " aead: " + aeadAlgorithm;
		}
		return @out + "]";
	}
}
