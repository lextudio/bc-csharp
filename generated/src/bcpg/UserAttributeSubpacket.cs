namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

/// <summary>Basic type for a user attribute sub-packet.</summary>
public partial class UserAttributeSubpacket {
	internal int type;

	private bool forceLongLength;

	// we preserve this as not everyone encodes length properly.
	protected byte[] data;

	protected UserAttributeSubpacket(global::Org.BouncyCastle.Bcpg.UserAttributeSubpacketTag type, byte[] data) : this((global::Org.BouncyCastle.Bcpg.UserAttributeSubpacketTag)(((int)type)), false, data) {
		int type_ = ((int)type);
	}

	protected internal UserAttributeSubpacket(global::Org.BouncyCastle.Bcpg.UserAttributeSubpacketTag type, bool forceLongLength, byte[] data) {
		int type_ = ((int)type);
		this.type = type_;
		this.forceLongLength = forceLongLength;
		this.data = data;
	}

	public virtual int GetType() {
		return type;
	}

	/// <summary>return the generic data making up the packet.</summary>
	public virtual byte[] Data {
		get {
			return data;
		}
	}

	public virtual void Encode(System.IO.Stream @out) {
		OutputStream out_ = Org.BouncyCastle.Sharpen.OutputStream.From(@out);
		int bodyLen = data.Length + 1;
		if (forceLongLength) {
			out_.Write(0xff);
			StreamUtilities.WriteBodyLen(out_, bodyLen);
		}
		else {
			StreamUtilities.WriteNewPacketLength(out_, bodyLen);
		}
		out_.Write(type);
		out_.Write(data);
	}

	public override bool Equals(object o) {
		if ((object)o == (object)this) {
			return true;
		}
		if (!(o is UserAttributeSubpacket)) {
			return false;
		}
		UserAttributeSubpacket other = (UserAttributeSubpacket)o;
		return this.type == other.type && Arrays.AreEqual(this.data, other.data);
	}

	public override int GetHashCode() {
		return type ^ Arrays.HashCode(data);
	}
}
