namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using Hex = Org.BouncyCastle.Utilities.Encoders.Hex;

public sealed partial class SessionID : Comparable<object> {
	private readonly byte[] id;

	public SessionID(byte[] id) {
		this.id = Arrays.Clone(id);
	}

	public int CompareTo(object o) {
		return Arrays.CompareUnsigned(id, ((SessionID)o).id);
	}

	public override bool Equals(object obj) {
		if (!(obj is SessionID)) {
			return false;
		}
		SessionID other = (SessionID)obj;
		return Arrays.AreEqual(id, other.id);
	}

	public byte[] Bytes {
		get {
			return Arrays.Clone(id);
		}
	}

	public override int GetHashCode() {
		return Arrays.HashCode(id);
	}

	public override string ToString() {
		// -DM Hex.toHexString
		return Hex.ToHexString(id);
	}
}
