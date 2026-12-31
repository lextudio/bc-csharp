namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using AeadEncDataPacket = Org.BouncyCastle.Bcpg.AeadEncDataPacket;
using IAeadAlgorithmTags = Org.BouncyCastle.Bcpg.IAeadAlgorithmTags;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;

/// <summary>
/// This is a deprecated LibrePGP signature subpacket with encryption mode numbers to indicate which modes
/// the key holder prefers to use with OCB Encrypted Data Packets (<see cref="AeadEncDataPacket"/>).
///  Implementations SHOULD ignore this subpacket and assume <see cref="IAeadAlgorithmTags.Ocb"/>.
/// </summary>
public partial class LibrePgpPreferredEncryptionModes : PreferredAlgorithms {
	public LibrePgpPreferredEncryptionModes(bool isCritical, int[] encryptionModes) : this(isCritical, false, PreferredAlgorithms.IntToByteArray(encryptionModes)) {
	}

	public LibrePgpPreferredEncryptionModes(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.LibrepgpPreferredEncryptionModes), critical, isLongLength, data) {
	}
}
