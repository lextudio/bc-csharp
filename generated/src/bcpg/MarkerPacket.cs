namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * Basic type for a marker packet
 */
public partial class MarkerPacket : ContainedPacket {
	// "PGP"
	internal byte[] marker = new byte[] { unchecked((byte)(0x50)), unchecked((byte)(0x47)), unchecked((byte)(0x50)) };

	public MarkerPacket(BcpgInputStream @in) : this(@in, false) {
	}

	public MarkerPacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.MARKER, newPacketFormat) {
		@in.ReadFully(marker);
	}

	public override void Encode(BcpgOutputStream @out) {
		@out.WritePacket(HasNewPacketFormat, IPacketTags.MARKER, marker);
	}
}
