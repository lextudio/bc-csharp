namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>A block of data associated with other packets in a PGP object stream.</summary>
public partial class InputStreamPacket : Packet {
	private BcpgInputStream @in;

	// it's unlikely this is being used, but just in case we'll mark
	// unknown inputs as reserved.
	public InputStreamPacket(BcpgInputStream @in) : base(IPacketTags.Reserved) {
		this.@in = @in;
	}

	internal InputStreamPacket(BcpgInputStream @in, int packetTag) : this(@in, packetTag, false) {
	}

	internal InputStreamPacket(BcpgInputStream @in, int packetTag, bool newPacketFormat) : base(packetTag, newPacketFormat) {
		this.@in = @in;
	}

	/// <summary>Obtains an input stream to read the contents of the packet.</summary>
	/// <value>the data in this packet.</value>
	public virtual BcpgInputStream InputStream {
		get {
			return @in;
		}
	}
}
