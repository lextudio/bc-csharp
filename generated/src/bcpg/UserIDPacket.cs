namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Strings = Org.BouncyCastle.Utilities.Strings;

/// <summary>Basic type for a user ID packet.</summary>
public partial class UserIdPacket : ContainedPacket, IUserDataPacket {
	private byte[] idData;

	public UserIdPacket(BcpgInputStream @in) : this(@in, false) {
	}

	public UserIdPacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.UserId, newPacketFormat) {
		this.idData = @in.ReadAll();
	}

	public UserIdPacket(string id) : base(IPacketTags.UserId) {
		this.idData = Strings.ToUtf8ByteArray(id);
	}

	public UserIdPacket(byte[] rawID) : base(IPacketTags.UserId) {
		this.idData = Arrays.Clone(rawID);
	}

	public virtual string Id {
		get {
			return Strings.FromUtf8ByteArray(idData);
		}
	}

	public virtual byte[] RawId {
		get {
			return Arrays.Clone(idData);
		}
	}

	public override bool Equals(object o) {
		if (o is UserIdPacket) {
			return Arrays.AreEqual(this.idData, ((UserIdPacket)o).idData);
		}
		return false;
	}

	public override int GetHashCode() {
		return Arrays.HashCode(this.idData);
	}

	public override void Encode(BcpgOutputStream @out) {
		@out.WritePacket(HasNewPacketFormat, IPacketTags.UserId, idData);
	}
}
