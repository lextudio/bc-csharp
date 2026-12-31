namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;

/// <summary>Basic type for a user attribute packet.</summary>
public partial class UserAttributePacket : ContainedPacket {
	private UserAttributeSubpacket[] subpackets;

	public UserAttributePacket(BcpgInputStream @in) : this(@in, false) {
	}

	public UserAttributePacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.UserAttribute, newPacketFormat) {
		UserAttributeSubpacketInputStream sIn = new UserAttributeSubpacketInputStream(@in);
		UserAttributeSubpacket sub;
		Vector<object> v = new Vector<object>();
		while ((sub = sIn.ReadPacket()) != null) {
			v.AddElement(sub);
		}
		subpackets = new UserAttributeSubpacket[v.Size()];
		for (int i = 0; i != subpackets.Length; i++) {
			subpackets[i] = (UserAttributeSubpacket)v.ElementAt(i);
		}
	}

	public UserAttributePacket(UserAttributeSubpacket[] subpackets) : base(IPacketTags.UserAttribute) {
		this.subpackets = subpackets;
	}

	public virtual UserAttributeSubpacket[] Subpackets {
		get {
			return subpackets;
		}
	}

	public override void Encode(BcpgOutputStream @out) {
		ByteArrayOutputStream bOut = new ByteArrayOutputStream();
		for (int i = 0; i != subpackets.Length; i++) {
			subpackets[i].Encode(bOut);
		}
		@out.WritePacket(HasNewPacketFormat, IPacketTags.UserAttribute, bOut.ToByteArray());
	}
}
