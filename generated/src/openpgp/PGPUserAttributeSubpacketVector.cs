namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using IUserAttributeSubpacketTags = Org.BouncyCastle.Bcpg.IUserAttributeSubpacketTags;
using IUserDataPacket = Org.BouncyCastle.Bcpg.IUserDataPacket;
using ImageAttribute = Org.BouncyCastle.Bcpg.Attr.ImageAttribute;
using UserAttributeSubpacket = Org.BouncyCastle.Bcpg.UserAttributeSubpacket;

/// <summary>Container for a list of user attribute subpackets.</summary>
public partial class PgpUserAttributeSubpacketVector : IUserDataPacket {
	public static PgpUserAttributeSubpacketVector FromSubpackets(UserAttributeSubpacket[] packets) {
		if (packets == null) {
			packets = new UserAttributeSubpacket[0];
		}
		return new PgpUserAttributeSubpacketVector(packets);
	}

	internal UserAttributeSubpacket[] packets;

	internal PgpUserAttributeSubpacketVector(UserAttributeSubpacket[] packets) {
		this.packets = packets;
	}

	public virtual UserAttributeSubpacket GetSubpacket(global::Org.BouncyCastle.Bcpg.UserAttributeSubpacketTag type) {
		int type_ = ((int)type);
		for (int i = 0; i != packets.Length; i++) {
			if (packets[i].GetType() == type_) {
				return packets[i];
			}
		}
		return null;
	}

	public virtual ImageAttribute ImageAttribute {
		get {
			UserAttributeSubpacket p = this.GetSubpacket((global::Org.BouncyCastle.Bcpg.UserAttributeSubpacketTag)(IUserAttributeSubpacketTags.ImageAttribute));
			if (p == null) {
				return null;
			}
			return (ImageAttribute)p;
		}
	}

	internal virtual UserAttributeSubpacket[] ToSubpacketArray() {
		return packets;
	}

	public override bool Equals(object o) {
		if ((object)o == (object)this) {
			return true;
		}
		if (o is PgpUserAttributeSubpacketVector) {
			PgpUserAttributeSubpacketVector other = (PgpUserAttributeSubpacketVector)o;
			if (other.packets.Length != packets.Length) {
				return false;
			}
			for (int i = 0; i != packets.Length; i++) {
				if (!other.packets[i].Equals(packets[i])) {
					return false;
				}
			}
			return true;
		}
		return false;
	}

	public override int GetHashCode() {
		int code = 0;
		for (int i = 0; i != packets.Length; i++) {
			code ^= packets[i].GetHashCode();
		}
		return code;
	}
}
