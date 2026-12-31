namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;

/// <summary>Basic type for a PGP packet.</summary>
public abstract partial class ContainedPacket : Packet, IEncodable {
	internal ContainedPacket(int packetTag) : this(packetTag, false) {
	}

	internal ContainedPacket(int packetTag, bool newPacketFormat) : base(packetTag, newPacketFormat) {
	}

	public virtual byte[] GetEncoded() {
		return GetEncoded(PacketFormat.Roundtrip);
	}

	public virtual byte[] GetEncoded(PacketFormat format) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		BcpgOutputStream pOut = new BcpgOutputStream(bOut, format);
		pOut.WritePacket(this);
		pOut.Close();
		return bOut.ToByteArray();
	}

	public abstract void Encode(BcpgOutputStream pOut);
}
