namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>Basic type for a marker packet</summary>
public partial class MarkerPacket : ContainedPacket {
	// "PGP"
	internal byte[] marker = new byte[] { unchecked((byte)(0x50)), unchecked((byte)(0x47)), unchecked((byte)(0x50)) };

	public MarkerPacket(BcpgInputStream @in) : this(@in, false) {
	}

	public MarkerPacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.Marker, newPacketFormat) {
		@in.ReadFully(marker);
	}

	public override void Encode(BcpgOutputStream @out) {
		@out.WritePacket(HasNewPacketFormat, IPacketTags.Marker, marker);
	}
}
