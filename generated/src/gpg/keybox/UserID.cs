namespace Org.BouncyCastle.Gpg.Keybox;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Strings = Org.BouncyCastle.Utilities.Strings;

public partial class UserID {
	private readonly long offsetToUserId;

	private readonly long lengthOfUserId;

	private readonly int userIdFlags;

	private readonly int validity;

	private readonly int reserved;

	private readonly byte[] userID;

	private UserID(long offsetToUserId, long lengthOfUserId, int userIdFlags, int validity, int reserved, byte[] userID) {
		this.offsetToUserId = offsetToUserId;
		this.lengthOfUserId = lengthOfUserId;
		this.userIdFlags = userIdFlags;
		this.validity = validity;
		this.reserved = reserved;
		this.userID = userID;
	}

	internal static UserID GetInstance(object src, int @base) {
		if (src is UserID) {
			return (UserID)src;
		}
		KeyBoxByteBuffer buffer = KeyBoxByteBuffer.Wrap(src);
		long offsetToUserId = buffer.U32();
		long lengthOfUserId = buffer.U32();
		int specialUserIdFlags = buffer.U16();
		int validity = buffer.U8();
		int reserved = buffer.U8();
		byte[] userID = buffer.RangeOf((int)(@base + offsetToUserId), (int)(@base + offsetToUserId + lengthOfUserId));
		return new UserID(offsetToUserId, lengthOfUserId, specialUserIdFlags, validity, reserved, userID);
	}

	public virtual long OffsetToUserId {
		get {
			return offsetToUserId;
		}
	}

	public virtual long LengthOfUserId {
		get {
			return lengthOfUserId;
		}
	}

	public virtual long UserIdFlags {
		get {
			return userIdFlags;
		}
	}

	public virtual int Validity {
		get {
			return validity;
		}
	}

	public virtual int Reserved {
		get {
			return reserved;
		}
	}

	public virtual byte[] GetUserID() {
		return Arrays.Clone(userID);
	}

	public virtual string UserIDAsString {
		get {
			return Strings.FromUtf8ByteArray(userID);
		}
	}
}
