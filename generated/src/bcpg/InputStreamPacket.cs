namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/*
 * A block of data associated with other packets in a PGP object stream.
 */
public partial class InputStreamPacket : Packet {
	private BcpgInputStream @in;

	// it's unlikely this is being used, but just in case we'll mark
	// unknown inputs as reserved.
	public InputStreamPacket(BcpgInputStream @in) : base(IPacketTags.RESERVED) {
		this.@in = @in;
	}

	internal InputStreamPacket(BcpgInputStream @in, int packetTag) : this(@in, packetTag, false) {
	}

	internal InputStreamPacket(BcpgInputStream @in, int packetTag, bool newPacketFormat) : base(packetTag, newPacketFormat) {
		this.@in = @in;
	}

	/*
	 * Obtains an input stream to read the contents of the packet.
	 *
	 * @return the data in this packet.
	 */
	public virtual BcpgInputStream GetInputStream() {
		return @in;
	}
}
