namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using IAeadAlgorithmTags = Org.BouncyCastle.Bcpg.IAeadAlgorithmTags;
using ISymmetricKeyAlgorithmTags = Org.BouncyCastle.Bcpg.ISymmetricKeyAlgorithmTags;
using PreferredAeadCiphersuites = Org.BouncyCastle.Bcpg.Sig.PreferredAeadCiphersuites;

/// <summary>Encryption mode (SEIPDv1 / SEIPDv2 / OED) and algorithms.</summary>
public partial class MessageEncryptionMechanism {
	private readonly EncryptedDataPacketType mode;

	private readonly int symmetricKeyAlgorithm;

	private readonly int aeadAlgorithm;

	/// <summary>Create a <see cref="MessageEncryptionMechanism"/> tuple.</summary>
	/// <param name="mode">encryption mode (packet type)</param>
	/// <param name="symmetricKeyAlgorithm">symmetric key algorithm for message encryption</param>
	/// <param name="aeadAlgorithm">aead algorithm for message encryption</param>
	private MessageEncryptionMechanism(EncryptedDataPacketType mode, int symmetricKeyAlgorithm, int aeadAlgorithm) {
		this.mode = mode;
		this.symmetricKeyAlgorithm = symmetricKeyAlgorithm;
		this.aeadAlgorithm = aeadAlgorithm;
	}

	/// <summary>
	/// Return the encryption mode (packet type) the message will use, or null where it will not be
	/// encrypted at all - see <see cref="MessageEncryptionMechanism.Unencrypted"/>, which a sign-only message uses. Test with
	/// <see cref="MessageEncryptionMechanism.IsEncrypted"/> before switching on the result.
	/// </summary>
	/// <value>encryption mode, null if unencrypted</value>
	public virtual EncryptedDataPacketType Mode {
		get {
			return mode;
		}
	}

	public virtual int SymmetricKeyAlgorithm {
		get {
			return symmetricKeyAlgorithm;
		}
	}

	public virtual int AeadAlgorithm {
		get {
			return aeadAlgorithm;
		}
	}

	/// <summary>
	/// The data will not be encrypted.
	/// Useful for sign-only operations.
	/// </summary>
	/// <returns>unencrypted encryption setup</returns>
	public static MessageEncryptionMechanism Unencrypted() {
		int none = 0;
		return new MessageEncryptionMechanism(null, ISymmetricKeyAlgorithmTags.Null, none);
	}

	public static MessageEncryptionMechanism LegacyEncryptedNonIntegrityProtected(int symmetricKeyAlgorithm) {
		int none = 0;
		return new MessageEncryptionMechanism(EncryptedDataPacketType.Sed, symmetricKeyAlgorithm, none);
	}

	/// <summary>The data will be encrypted and integrity protected using a SEIPDv1 packet.</summary>
	/// <param name="symmetricKeyAlgorithm">symmetric cipher algorithm for message encryption</param>
	/// <returns>sym. enc. integrity protected encryption setup</returns>
	public static MessageEncryptionMechanism IntegrityProtected(int symmetricKeyAlgorithm) {
		int none = 0;
		return new MessageEncryptionMechanism(EncryptedDataPacketType.SEIPDv1, symmetricKeyAlgorithm, none);
	}

	/// <summary>The data will be OCB-encrypted as specified by the non-standard LibrePGP document.</summary>
	/// <param name="symmetricKeyAlgorithm">
	/// symmetric key algorithm which will be combined with OCB to form
	///                              an OCB-encrypted data packet
	/// </param>
	/// <returns>LibrePGP OCB encryption setup</returns>
	public static MessageEncryptionMechanism LibrePgp(int symmetricKeyAlgorithm) {
		return new MessageEncryptionMechanism(EncryptedDataPacketType.LibrepgpOed, symmetricKeyAlgorithm, IAeadAlgorithmTags.Ocb);
	}

	/// <summary>The data will be AEAD-encrypted using the method described in RFC9580.</summary>
	/// <param name="symmetricKeyAlgorithm">symmetric cipher algorithm</param>
	/// <param name="aeadAlgorithm">AEAD algorithm</param>
	/// <returns>AEAD encryption setup</returns>
	public static MessageEncryptionMechanism Aead(int symmetricKeyAlgorithm, int aeadAlgorithm) {
		return new MessageEncryptionMechanism(EncryptedDataPacketType.SEIPDv2, symmetricKeyAlgorithm, aeadAlgorithm);
	}

	public static MessageEncryptionMechanism Aead(PreferredAeadCiphersuites.Combination combination) {
		return Aead(combination.SymmetricAlgorithm, combination.AeadAlgorithm);
	}

	/// <summary>Return true, if the message will be encrypted.</summary>
	/// <value>is encrypted</value>
	public virtual bool IsEncrypted {
		get {
			return symmetricKeyAlgorithm != ISymmetricKeyAlgorithmTags.Null;
		}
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
		return Mode == m.Mode && SymmetricKeyAlgorithm == m.SymmetricKeyAlgorithm && AeadAlgorithm == m.AeadAlgorithm;
	}

	public override string ToString() {
		if (mode == null) {
			return "unencrypted";
		}
		string @out = mode.Name() + "[cipher: " + symmetricKeyAlgorithm;
		if (mode == EncryptedDataPacketType.SEIPDv2 || mode == EncryptedDataPacketType.LibrepgpOed) {
			@out += " aead: " + aeadAlgorithm;
		}
		return @out + "]";
	}
}
