namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Strings = Org.BouncyCastle.Utilities.Strings;

/*
 * Basic type for a user ID packet.
 */
public partial class UserIdPacket : ContainedPacket, IUserDataPacket {
	private byte[] idData;

	public UserIdPacket(BcpgInputStream @in) : this(@in, false) {
	}

	public UserIdPacket(BcpgInputStream @in, bool newPacketFormat) : base(IPacketTags.USER_ID, newPacketFormat) {
		this.idData = @in.ReadAll();
	}

	public UserIdPacket(string id) : base(IPacketTags.USER_ID) {
		this.idData = Strings.ToUtf8ByteArray(id);
	}

	public UserIdPacket(byte[] rawID) : base(IPacketTags.USER_ID) {
		this.idData = Arrays.Clone(rawID);
	}

	public virtual string GetId() {
		return Strings.FromUtf8ByteArray(idData);
	}

	public virtual byte[] GetRawId() {
		return Arrays.Clone(idData);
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
		@out.WritePacket(HasNewPacketFormat, IPacketTags.USER_ID, idData);
	}
}
