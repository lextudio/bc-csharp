namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

public partial class Packet : IPacketTags {
	private readonly int packetTag;

	private readonly bool newPacketFormat;

	// for API compatibility
	public Packet() : this(IPacketTags.Reserved) {
	}

	internal Packet(int packetTag) : this(packetTag, false) {
	}

	internal Packet(int packetTag, bool newPacketFormat) {
		this.packetTag = packetTag;
		this.newPacketFormat = newPacketFormat;
	}

	/// <summary>Return the tag of the packet.</summary>
	/// <returns>packet tag</returns>
	public global::Org.BouncyCastle.Bcpg.PacketTag PacketTag {
		get {
			return (global::Org.BouncyCastle.Bcpg.PacketTag)(packetTag);
		}
	}

	/// <summary>
	/// Return true, if this instance of a packet was encoded using the new packet format.
	/// If the packet was encoded using the old legacy format, return false instead.
	/// </summary>
	/// <returns>true if new packet format encoding is used</returns>
	public virtual bool HasNewPacketFormat {
		get {
			return newPacketFormat;
		}
	}

	/// <summary>
	/// Returns whether the packet is to be considered critical for v6 implementations.
	/// Packets with tags less than or equal to 39 are critical.
	/// Tags 40 to 59 are reserved for unassigned, non-critical packets.
	/// Tags 60 to 63 are non-critical private or experimental packets.
	/// </summary>
	/// <seealso href="https://www.rfc-editor.org/rfc/rfc9580.html#name-packet-tags"/>
	/// <returns>true if the packet is critical, false otherwise.</returns>
	public virtual bool IsCritical {
		get {
			return ((int)PacketTag) <= 39;
		}
	}

	internal static int SanitizeLength(int len, int max, string variableName) {
		if (len < 0) {
			throw new MalformedPacketException(variableName + " cannot be negative.");
		}
		if (len > max) {
			throw new MalformedPacketException(variableName + " (" + len + ") exceeds limit (" + max + ").");
		}
		return len;
	}
}
