namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using PgpCompressedData = Org.BouncyCastle.Bcpg.OpenPgp.PgpCompressedData;
using PgpEncryptedData = Org.BouncyCastle.Bcpg.OpenPgp.PgpEncryptedData;
using PgpLiteralData = Org.BouncyCastle.Bcpg.OpenPgp.PgpLiteralData;
using PgpMarker = Org.BouncyCastle.Bcpg.OpenPgp.PgpMarker;
using PgpOnePassSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpOnePassSignature;
using PgpOnePassSignatureList = Org.BouncyCastle.Bcpg.OpenPgp.PgpOnePassSignatureList;
using PgpPadding = Org.BouncyCastle.Bcpg.OpenPgp.PgpPadding;
using PgpPublicKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKey;
using PgpPublicKeyEncryptedData = Org.BouncyCastle.Bcpg.OpenPgp.PgpPublicKeyEncryptedData;
using PgpSecretKey = Org.BouncyCastle.Bcpg.OpenPgp.PgpSecretKey;
using PgpSignature = Org.BouncyCastle.Bcpg.OpenPgp.PgpSignature;
using PgpSymmetricKeyEncryptedData = Org.BouncyCastle.Bcpg.OpenPgp.PgpSymmetricKeyEncryptedData;
using PgpUserAttributeSubpacketVector = Org.BouncyCastle.Bcpg.OpenPgp.PgpUserAttributeSubpacketVector;

/// <summary>Basic PGP packet tag types.</summary>
public partial interface IPacketTags {
	public const int Reserved = 0;

	//  Reserved - a packet tag must not have this value
	/// <summary>
	/// Public-Key (Persistent-Key) Encrypted Session-Key Packet.
	/// Packet class: <see cref="PublicKeyEncSessionPacket"/>
	/// Business logic: <see cref="PgpPublicKeyEncryptedData"/>
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-public-key-encrypted-sessio"/>
	public const int PublicKeyEncSession = 1;

	// Public-Key Encrypted Session Key Packet
	/// <summary>
	/// Signature Packet.
	/// Packet class: <see cref="SignaturePacket"/>
	/// Business logic: <see cref="PgpSignature"/>
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-signature-packet-type-id-2"/>
	public const int SIGNATURE = 2;

	// Signature Packet
	/// <summary>
	/// Symmetric Key (String-to-Key) Encrypted Session-Key Packet.
	/// Packet class: <see cref="SymmetricKeyEncSessionPacket"/>
	/// Business logic: <see cref="PgpSymmetricKeyEncryptedData"/>
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-symmetric-key-encrypted-ses"/>
	public const int SymmetricKeyEncSession = 3;

	// Symmetric-Key Encrypted Session Key Packet
	/// <summary>
	/// One-Pass-Signature Packet.
	/// Packet class: <see cref="OnePassSignaturePacket"/>
	/// Business logic: <see cref="PgpOnePassSignature"/>,
	/// <see cref="PgpOnePassSignatureList"/>
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-one-pass-signature-packet-t"/>
	public const int OnePassSignature = 4;

	// One-Pass Signature Packet
	/// <summary>
	/// (Primary) Secret-Key Packet.
	/// Packet class: <see cref="SecretKeyPacket"/>
	/// Business logic: <see cref="PgpSecretKey"/>
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-secret-key-packet-type-id-5"/>
	public const int SecretKey = 5;

	// Secret Key Packet
	/// <summary>
	/// (Primary) Public-Key Packet.
	/// Packet class: <see cref="PublicKeyPacket"/>
	/// Business logic: <see cref="PgpPublicKey"/>
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-public-key-packet-type-id-6"/>
	public const int PUBLIC_KEY = 6;

	// Public Key Packet
	/// <summary>
	/// Secret-Subkey Packet.
	/// Packet class: <see cref="SecretSubkeyPacket"/>
	/// Business logic: <see cref="PgpSecretKey"/>
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-secret-subkey-packet-type-i"/>
	public const int SecretSubkey = 7;

	// Secret Subkey Packet
	/// <summary>
	/// Compressed-Data Packet.
	/// Packet class: <see cref="CompressedDataPacket"/>
	/// Business logic: <see cref="PgpCompressedData"/>
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-compressed-data-packet-type"/>
	public const int CompressedData = 8;

	// Compressed Data Packet
	/// <summary>
	/// Symmetrically Encrypted Data Packet.
	/// Packet class: <see cref="SymmetricEncDataPacket"/>
	/// Business logic: <see cref="PgpSymmetricKeyEncryptedData"/>
	/// Note: This encrypted data packet in favor of <see cref="IPacketTags.SymEncIntegrityPro"/>.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-symmetrically-encrypted-dat"/>
	public const int SymmetricKeyEnc = 9;

	// Symmetrically Encrypted Data Packet
	/// <summary>
	/// Marker Packet.
	/// Packet class: <see cref="MarkerPacket"/>
	/// Business logic: <see cref="PgpMarker"/>
	/// This packet is deprecated and MUST be ignored.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-marker-packet-type-id-10"/>
	public const int Marker = 10;

	// Marker Packet
	/// <summary>
	/// Literal Data Packet.
	/// Packet class: <see cref="LiteralDataPacket"/>
	/// Business logic: <see cref="PgpLiteralData"/>
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-literal-data-packet-type-id"/>
	public const int LiteralData = 11;

	// Literal Data Packet
	/// <summary>
	/// Trust Packet.
	/// Packet class: <see cref="TrustPacket"/>
	/// This class has no dedicated business logic implementation.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-trust-packet-type-id-12"/>
	public const int Trust = 12;

	// Trust Packet
	/// <summary>
	/// User ID Packet.
	/// Packet class: <see cref="UserIdPacket"/>
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-user-id-packet-type-id-13"/>
	public const int UserId = 13;

	// User ID Packet
	/// <summary>
	/// Public-Subkey Packet.
	/// Packet class: <see cref="PublicSubkeyPacket"/>
	/// Business logic: <see cref="PgpPublicKey"/>
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-public-subkey-packet-type-i"/>
	public const int PublicSubkey = 14;

	// Public Subkey Packet
	/// <summary>
	/// User Attribute Packet.
	/// Packet class: <see cref="UserAttributePacket"/>
	/// Business logic: <see cref="PgpUserAttributeSubpacketVector"/>
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-user-attribute-packet-type-"/>
	public const int UserAttribute = 17;

	// User attribute
	/// <summary>
	/// Symmetrically Encrypted, Integrity-Protected Data Packet.
	/// Packet class: <see cref="SymmetricEncIntegrityPacket"/>
	/// Business logic: <see cref="PgpSymmetricKeyEncryptedData"/>
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-symmetrically-encrypted-int"/>
	public const int SymEncIntegrityPro = 18;

	// Symmetric encrypted, integrity protected
	/// <summary>
	/// Modification Detection Code Packet.
	/// This is no longer a stand-alone packet and has been integrated into the <see cref="IPacketTags.SymEncIntegrityPro"/>.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-terminology-changes"/>
	public const int ModDetectionCode = 19;

	// Modification detection code
	/// <summary>
	/// OCB Encrypted Data Packet (LibrePGP only).
	/// This packet is not used by the official OpenPGP standard.
	/// Packet class: <see cref="AeadEncDataPacket"/>
	/// Business logic: <see cref="PgpEncryptedData"/>
	/// </summary>
	/// <seealso href="https://www.ietf.org/archive/id/draft-koch-librepgp-01.html#name-ocb-encrypted-data-packet-t"/>
	public const int AeadEncData = 20;

	// AEAD Encrypted Data (seems deprecated)
	/// <summary>
	/// Padding Packet.
	/// Packet class: <see cref="PaddingPacket"/>
	/// Business logic: <see cref="PgpPadding"/>
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-padding-packet-type-id-21"/>
	public const int PADDING = 21;

	// Padding Packet
	public const int Experimental1 = 60;

	// Private or Experimental Values
	public const int Experimental2 = 61;

	public const int Experimental3 = 62;

	public const int Experimental4 = 63;
}
