namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using SignatureSubpacket = Org.BouncyCastle.Bcpg.SignatureSubpacket;
using UserAttributePacket = Org.BouncyCastle.Bcpg.UserAttributePacket;
using UserAttributeSubpacket = Org.BouncyCastle.Bcpg.UserAttributeSubpacket;
using UserIdPacket = Org.BouncyCastle.Bcpg.UserIdPacket;

/// <summary>
/// Total orders on the packets a merge indexes, each agreeing with the packet's equals(), so that the
/// index can be an ordered tree rather than a hash table. Every field of these packets is chosen by
/// whoever wrote the copy being merged, and so is its hash code: a copy flooded with user IDs, user
/// attributes or unhashed subpackets that all share one hash code drives a hash table's lookups back
/// to a scan of the bucket - and the merge back to quadratic - where a tree stays at log n.
/// </summary>
internal sealed partial class MergeOrder {
	internal sealed class Comparator_1 : Comparator<object> {
		internal Comparator_1() {
		}

		public int Compare(object a, object b) {
			SignatureSubpacket sa = (SignatureSubpacket)a;
			SignatureSubpacket sb = (SignatureSubpacket)b;
			if (sa.GetType() != sb.GetType()) {
				return sa.GetType() < sb.GetType() ? -1 : 1;
			}
			if (sa.IsCritical != sb.IsCritical) {
				return sa.IsCritical ? 1 : -1;
			}
			return Arrays.CompareUnsigned(sa.GetData(), sb.GetData());
		}
	}

	/// <summary>
	/// Signature subpackets by type, criticality and then data, as <see cref="SignatureSubpacket.Equals"/>.
	/// </summary>
	internal static readonly Comparator<object> SIGNATURE_SUBPACKET = new Comparator_1();

	internal sealed class Comparator_2 : Comparator<object> {
		internal Comparator_2() {
		}

		public int Compare(object a, object b) {
			int kindA = MergeOrder.Kind(a);
			int kindB = MergeOrder.Kind(b);
			if (kindA != kindB) {
				return kindA < kindB ? -1 : 1;
			}
			switch (kindA) {
			case 0:
				return Arrays.CompareUnsigned(((UserIdPacket)a).RawId, ((UserIdPacket)b).RawId);
			case 1:
				return MergeOrder.CompareSubpackets(((PgpUserAttributeSubpacketVector)a).ToSubpacketArray(), ((PgpUserAttributeSubpacketVector)b).ToSubpacketArray());
			case 2:
				return MergeOrder.CompareSubpackets(((UserAttributePacket)a).Subpackets, ((UserAttributePacket)b).Subpackets);
			default:
				// no other user data packet type exists; keep equals() consistent and the rest stable
				if (a.Equals(b)) {
					return 0;
				}
				int ha = JavaSystem.IdentityHashCode(a);
				int hb = JavaSystem.IdentityHashCode(b);
				return ha < hb ? -1 : 1;
			}
		}
	}

	/// <summary>
	/// User IDs and user attributes: user IDs first, by their raw bytes; user attribute vectors by
	/// their subpackets, each by type and then data - the fields <see cref="UserIdPacket.Equals"/> and
	/// <see cref="PgpUserAttributeSubpacketVector.Equals"/> compare.
	/// </summary>
	internal static readonly Comparator<object> USER_DATA = new Comparator_2();

	private static int Kind(object packet) {
		if (packet is UserIdPacket) {
			return 0;
		}
		if (packet is PgpUserAttributeSubpacketVector) {
			return 1;
		}
		if (packet is UserAttributePacket) {
			return 2;
		}
		return 3;
	}

	private static int CompareSubpackets(UserAttributeSubpacket[] a, UserAttributeSubpacket[] b) {
		if (a.Length != b.Length) {
			return a.Length < b.Length ? -1 : 1;
		}
		for (int i = 0; i != a.Length; i++) {
			if (a[i].GetType() != b[i].GetType()) {
				return a[i].GetType() < b[i].GetType() ? -1 : 1;
			}
			int c = Arrays.CompareUnsigned(a[i].Data, b[i].Data);
			if (c != 0) {
				return c;
			}
		}
		return 0;
	}

	internal static int CompareLongs(long a, long b) {
		return a < b ? -1 : (a == b ? 0 : 1);
	}

	private MergeOrder() {
	}
}
