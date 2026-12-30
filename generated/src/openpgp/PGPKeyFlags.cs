namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

/*
 * key flag values for the KeyFlags subpacket.
 */
public partial interface PgpKeyFlags {
	public const int CanCertify = 0x01;

	// This key may be used to certify other keys.
	public const int CanSign = 0x02;

	// This key may be used to sign data.
	public const int CAN_ENCRYPT_COMMS = 0x04;

	// This key may be used to encrypt communications.
	public const int CanEncryptStorage = 0x08;

	// This key may be used to encrypt storage.
	public const int MaybeSplit = 0x10;

	// The private component of this key may have been split by a secret-sharing mechanism.
	public const int CAN_AUTHENTICATE = 0x20;

	// This key maybe used for authentication.
	public const int MaybeShared = 0x80;
}
