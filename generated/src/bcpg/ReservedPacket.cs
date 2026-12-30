namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

public partial class ReservedPacket : InputStreamPacket {
	public ReservedPacket(BcpgInputStream @in) : this(@in, false) {
	}

	public ReservedPacket(BcpgInputStream @in, bool newPacketFormat) : base(@in, IPacketTags.RESERVED, newPacketFormat) {
	}
}
