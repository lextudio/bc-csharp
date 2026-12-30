namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using InputStreamPacket = Org.BouncyCastle.Bcpg.InputStreamPacket;
using PgpEncryptedDataList = Org.BouncyCastle.Bcpg.OpenPgp.PgpEncryptedDataList;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using SymmetricEncDataPacket = Org.BouncyCastle.Bcpg.SymmetricEncDataPacket;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;
using UnsupportedPacketVersionException = Org.BouncyCastle.Bcpg.UnsupportedPacketVersionException;

/*
 * Encryption Mode.
 */
public partial class EncryptedDataPacketType : Org.BouncyCastle.Sharpen.Enum {
	/*
	 * Symmetrically-Encrypted Data packet.
	 * This method is deprecated, as it does not protect against malleability.
	 *
	 * @deprecated
	 */
	public static readonly EncryptedDataPacketType SED = (EncryptedDataPacketType)new EncryptedDataPacketType().Init("SED", 0);

	// deprecated
	/*
	 * Symmetrically-Encrypted-Integrity-Protected Data packet version 1.
	 * This method protects the message using symmetric encryption as specified in RFC4880.
	 * Support for this encryption mode is signalled using
	 * {@link org.bouncycastle.bcpg.sig.Features#FEATURE_MODIFICATION_DETECTION}.
	 */
	public static readonly EncryptedDataPacketType SEIPDv1 = (EncryptedDataPacketType)new EncryptedDataPacketType().Init("SEIPDv1", 1);

	// v4
	/*
	 * Symmetrically-Encrypted-Integrity-Protected Data packet version 2.
	 * This method protects the message using an AEAD encryption scheme specified in RFC9580.
	 * Support for this feature is signalled using {@link org.bouncycastle.bcpg.sig.Features#FEATURE_SEIPD_V2}.
	 */
	public static readonly EncryptedDataPacketType SEIPDv2 = (EncryptedDataPacketType)new EncryptedDataPacketType().Init("SEIPDv2", 2);

	// v6
	/*
	 * LibrePGP OCB-Encrypted Data packet.
	 * This method protects the message using an AEAD encryption scheme specified in LibrePGP.
	 * Support for this feature is signalled using {@link org.bouncycastle.bcpg.sig.Features#FEATURE_AEAD_ENCRYPTED_DATA}.
	 */
	public static readonly EncryptedDataPacketType LIBREPGP_OED = (EncryptedDataPacketType)new EncryptedDataPacketType().Init("LIBREPGP_OED", 3);

	private static readonly EncryptedDataPacketType[] values_ = { SED, SEIPDv1, SEIPDv2, LIBREPGP_OED };

	public static EncryptedDataPacketType[] Values() {
		return (EncryptedDataPacketType[])values_.Clone();
	}

	public static EncryptedDataPacketType ValueOf(string name) {
		return (EncryptedDataPacketType)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(EncryptedDataPacketType), name);
	}

	// "v5"
	/*
	 * Detect the type of the PGPEncryptedDataList's encrypted data packet.
	 *
	 * @param encDataList encrypted data list
	 * @return encrypted data packet type
	 * @throws PGPException if an unexpected data packet is encountered.
	 */
	public static EncryptedDataPacketType Of(PgpEncryptedDataList encDataList) {
		return Of(encDataList.GetEncryptedData());
	}

	/*
	 * Detect the type the provided encrypted data packet.
	 *
	 * @param encData encrypted data packet
	 * @return encrypted data packet type
	 * @throws PGPException if an unexpected data packet is encountered.
	 */
	public static EncryptedDataPacketType Of(InputStreamPacket encData) {
		if (encData is SymmetricEncIntegrityPacket) {
			SymmetricEncIntegrityPacket seipd = (SymmetricEncIntegrityPacket)encData;
			if (seipd.Version == SymmetricEncIntegrityPacket.Version1) {
				return SEIPDv1;
			}
			else if (seipd.Version == SymmetricEncIntegrityPacket.Version2) {
				return SEIPDv2;
			}
			else {
				throw new UnsupportedPacketVersionException("Symmetrically-Encrypted Integrity-Protected Data Packet of unknown version encountered: " + seipd.Version);
			}
		}
		else if (encData is AeadEncDataPacket) {
			return LIBREPGP_OED;
		}
		else if (encData is SymmetricEncDataPacket) {
			return SED;
		}
		else {
			throw new PgpException("Unexpected packet type: " + encData.GetType().GetName());
		}
	}
}
