namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * Basic PGP signature sub-packet tag types.
 */
public partial interface ISignatureSubpacketTags {
	public const int CREATION_TIME = 2;

	// signature creation time
	public const int EXPIRE_TIME = 3;

	// signature expiration time
	public const int EXPORTABLE = 4;

	// exportable certification
	public const int TRUST_SIG = 5;

	// trust signature
	public const int REG_EXP = 6;

	// regular expression
	public const int REVOCABLE = 7;

	// revocable
	public const int KEY_EXPIRE_TIME = 9;

	// key expiration time
	public const int PLACEHOLDER = 10;

	// placeholder for backward compatibility
	public const int PREFERRED_SYM_ALGS = 11;

	// preferred symmetric algorithms
	public const int REVOCATION_KEY = 12;

	// revocation key
	public const int ISSUER_KEY_ID = 16;

	// issuer key ID
	public const int NOTATION_DATA = 20;

	// notation data
	public const int PREFERRED_HASH_ALGS = 21;

	// preferred hash algorithms
	public const int PREFERRED_COMP_ALGS = 22;

	// preferred compression algorithms
	public const int KEY_SERVER_PREFS = 23;

	// key server preferences
	public const int PREFERRED_KEY_SERV = 24;

	// preferred key server
	public const int PRIMARY_USER_ID = 25;

	// primary user id
	public const int POLICY_URL = 26;

	// policy URL
	public const int KEY_FLAGS = 27;

	// key flags
	public const int SIGNER_USER_ID = 28;

	// signer's user id
	public const int REVOCATION_REASON = 29;

	// reason for revocation
	public const int FEATURES = 30;

	// features
	public const int SIGNATURE_TARGET = 31;

	// signature target
	public const int EMBEDDED_SIGNATURE = 32;

	// embedded signature
	public const int ISSUER_FINGERPRINT = 33;

	// issuer key fingerprint
	public const int LIBREPGP_PREFERRED_ENCRYPTION_MODES = 34;

	//  public static final int PREFERRED_AEAD_ALGORITHMS = 34;// RESERVED since rfc9580
	public const int INTENDED_RECIPIENT_FINGERPRINT = 35;

	// intended recipient fingerprint
	public const int ATTESTED_CERTIFICATIONS = 37;

	// attested certifications (RESERVED)
	public const int KEY_BLOCK = 38;

	// Key Block (RESERVED)
	public const int PREFERRED_AEAD_ALGORITHMS = 39;
}
