namespace Org.BouncyCastle.Bcpg.Sig;

using Org.BouncyCastle.Sharpen;
using ISignatureSubpacketTags = Org.BouncyCastle.Bcpg.ISignatureSubpacketTags;

/*
 * This is a deprecated LibrePGP signature subpacket with encryption mode numbers to indicate which modes
 * the key holder prefers to use with OCB Encrypted Data Packets ({@link org.bouncycastle.bcpg.AEADEncDataPacket}).
 *  Implementations SHOULD ignore this subpacket and assume {@link org.bouncycastle.bcpg.AEADAlgorithmTags#OCB}.
 */
public partial class LibrePgpPreferredEncryptionModes : PreferredAlgorithms {
	public LibrePgpPreferredEncryptionModes(bool isCritical, int[] encryptionModes) : this(isCritical, false, PreferredAlgorithms.IntToByteArray(encryptionModes)) {
	}

	public LibrePgpPreferredEncryptionModes(bool critical, bool isLongLength, byte[] data) : base((global::Org.BouncyCastle.Bcpg.SignatureSubpacketTag)(ISignatureSubpacketTags.LIBREPGP_PREFERRED_ENCRYPTION_MODES), critical, isLongLength, data) {
	}
}
