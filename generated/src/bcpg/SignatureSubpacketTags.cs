namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>Basic PGP signature sub-packet tag types.</summary>
public partial interface ISignatureSubpacketTags {
	public const int CreationTime = 2;

	// signature creation time
	public const int ExpireTime = 3;

	// signature expiration time
	public const int Exportable = 4;

	// exportable certification
	public const int TrustSig = 5;

	// trust signature
	public const int RegExp = 6;

	// regular expression
	public const int Revocable = 7;

	// revocable
	public const int KeyExpireTime = 9;

	// key expiration time
	public const int Placeholder = 10;

	// placeholder for backward compatibility
	public const int PreferredSymAlgs = 11;

	// preferred symmetric algorithms
	public const int RevocationKey = 12;

	// revocation key
	public const int IssuerKeyId = 16;

	// issuer key ID
	public const int NotationData = 20;

	// notation data
	public const int PreferredHashAlgs = 21;

	// preferred hash algorithms
	public const int PreferredCompAlgs = 22;

	// preferred compression algorithms
	public const int KeyServerPrefs = 23;

	// key server preferences
	public const int PreferredKeyServ = 24;

	// preferred key server
	public const int PrimaryUserId = 25;

	// primary user id
	public const int PolicyUrl = 26;

	// policy URL
	public const int KeyFlags = 27;

	// key flags
	public const int SignerUserId = 28;

	// signer's user id
	public const int RevocationReason = 29;

	// reason for revocation
	public const int Features = 30;

	// features
	public const int SignatureTarget = 31;

	// signature target
	public const int EmbeddedSignature = 32;

	// embedded signature
	public const int IssuerFingerprint = 33;

	// issuer key fingerprint
	public const int LibrepgpPreferredEncryptionModes = 34;

	//  public static final int PREFERRED_AEAD_ALGORITHMS = 34;// RESERVED since rfc9580
	public const int IntendedRecipientFingerprint = 35;

	// intended recipient fingerprint
	public const int AttestedCertifications = 37;

	// attested certifications (RESERVED)
	public const int KeyBlock = 38;

	// Key Block (RESERVED)
	public const int PreferredAeadAlgorithms = 39;
}
