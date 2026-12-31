namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>Basic type for a symmetric key encrypted packet</summary>
public partial class SymmetricEncDataPacket : InputStreamPacket, IBcpgHeaderObject {
	public SymmetricEncDataPacket(BcpgInputStream @in) : this(@in, false) {
	}

	public SymmetricEncDataPacket(BcpgInputStream @in, bool newPacketFormat) : base(@in, IPacketTags.SymmetricKeyEnc, newPacketFormat) {
	}

	public SymmetricEncDataPacket() : base(null, IPacketTags.SymmetricKeyEnc) {
	}

	public virtual int GetType() {
		return IPacketTags.SymmetricKeyEnc;
	}

	public virtual void Encode(BcpgOutputStream bcpgOut) {
		// nothing to add
	}
}
