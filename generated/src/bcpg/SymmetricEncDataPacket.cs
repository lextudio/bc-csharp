namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * Basic type for a symmetric key encrypted packet
 */
public partial class SymmetricEncDataPacket : InputStreamPacket, IBcpgHeaderObject {
	public SymmetricEncDataPacket(BcpgInputStream @in) : this(@in, false) {
	}

	public SymmetricEncDataPacket(BcpgInputStream @in, bool newPacketFormat) : base(@in, IPacketTags.SYMMETRIC_KEY_ENC, newPacketFormat) {
	}

	public SymmetricEncDataPacket() : base(null, IPacketTags.SYMMETRIC_KEY_ENC) {
	}

	public virtual int GetType() {
		return IPacketTags.SYMMETRIC_KEY_ENC;
	}

	public virtual void Encode(BcpgOutputStream bcpgOut) {
		// nothing to add
	}
}
