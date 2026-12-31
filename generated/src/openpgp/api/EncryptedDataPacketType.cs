namespace Org.BouncyCastle.Bcpg.OpenPgp.Api;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using Features = Org.BouncyCastle.Bcpg.Sig.Features;
using InputStreamPacket = Org.BouncyCastle.Bcpg.InputStreamPacket;
using PgpEncryptedDataList = Org.BouncyCastle.Bcpg.OpenPgp.PgpEncryptedDataList;
using PgpException = Org.BouncyCastle.Bcpg.OpenPgp.PgpException;
using SymmetricEncDataPacket = Org.BouncyCastle.Bcpg.SymmetricEncDataPacket;
using SymmetricEncIntegrityPacket = Org.BouncyCastle.Bcpg.SymmetricEncIntegrityPacket;
using UnsupportedPacketVersionException = Org.BouncyCastle.Bcpg.UnsupportedPacketVersionException;

/// <summary>Encryption Mode.</summary>
public partial class EncryptedDataPacketType : Org.BouncyCastle.Sharpen.Enum {
	/// <summary>
	/// Symmetrically-Encrypted Data packet.
	/// This method is deprecated, as it does not protect against malleability.
	/// </summary>
	/// <remarks>Deprecated.</remarks>
	public static readonly EncryptedDataPacketType Sed = (EncryptedDataPacketType)new EncryptedDataPacketType().Init("SED", 0);

	// deprecated
	/// <summary>
	/// Symmetrically-Encrypted-Integrity-Protected Data packet version 1.
	/// This method protects the message using symmetric encryption as specified in RFC4880.
	/// Support for this encryption mode is signalled using
	/// <see cref="Features.FeatureModificationDetection"/>.
	/// </summary>
	public static readonly EncryptedDataPacketType SEIPDv1 = (EncryptedDataPacketType)new EncryptedDataPacketType().Init("SEIPDv1", 1);

	// v4
	/// <summary>
	/// Symmetrically-Encrypted-Integrity-Protected Data packet version 2.
	/// This method protects the message using an AEAD encryption scheme specified in RFC9580.
	/// Support for this feature is signalled using <see cref="Features.FeatureSeipdV2"/>.
	/// </summary>
	public static readonly EncryptedDataPacketType SEIPDv2 = (EncryptedDataPacketType)new EncryptedDataPacketType().Init("SEIPDv2", 2);

	// v6
	/// <summary>
	/// LibrePGP OCB-Encrypted Data packet.
	/// This method protects the message using an AEAD encryption scheme specified in LibrePGP.
	/// Support for this feature is signalled using <see cref="Features.FeatureAeadEncryptedData"/>.
	/// </summary>
	public static readonly EncryptedDataPacketType LibrepgpOed = (EncryptedDataPacketType)new EncryptedDataPacketType().Init("LIBREPGP_OED", 3);

	private static readonly EncryptedDataPacketType[] values_ = { Sed, SEIPDv1, SEIPDv2, LibrepgpOed };

	public static EncryptedDataPacketType[] Values() {
		return (EncryptedDataPacketType[])values_.Clone();
	}

	public static EncryptedDataPacketType ValueOf(string name) {
		return (EncryptedDataPacketType)Org.BouncyCastle.Sharpen.Enum.ValueOf(typeof(EncryptedDataPacketType), name);
	}

	// "v5"
	/// <summary>Detect the type of the PGPEncryptedDataList's encrypted data packet.</summary>
	/// <param name="encDataList">encrypted data list</param>
	/// <returns>encrypted data packet type</returns>
	/// <exception cref="PgpException">if an unexpected data packet is encountered.</exception>
	public static EncryptedDataPacketType Of(PgpEncryptedDataList encDataList) {
		return Of(encDataList.EncryptedData);
	}

	/// <summary>Detect the type the provided encrypted data packet.</summary>
	/// <param name="encData">encrypted data packet</param>
	/// <returns>encrypted data packet type</returns>
	/// <exception cref="PgpException">if an unexpected data packet is encountered.</exception>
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
			return LibrepgpOed;
		}
		else if (encData is SymmetricEncDataPacket) {
			return Sed;
		}
		else {
			throw new PgpException("Unexpected packet type: " + encData.GetType().GetName());
		}
	}
}
