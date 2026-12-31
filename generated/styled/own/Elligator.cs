namespace Org.BouncyCastle.Math.EC.Rfc7748 {
	public abstract partial class X25519 {
		public abstract partial class Elligator2 {
			public static void MapSumToSubgroup(System.ReadOnlySpan<byte> fes, System.Span<byte> r) => Map(fes, r, PointSize * 2, MapSumToSubgroup);
			public static void MapToSubgroup(System.ReadOnlySpan<byte> fe, System.Span<byte> r) => Map(fe, r, PointSize, MapToSubgroup);
			static void Map(System.ReadOnlySpan<byte> from, System.Span<byte> to, int size, System.Action<byte[], int, byte[], int> map) {
				if (from.Length != size || to.Length != PointSize) throw new System.ArgumentException("invalid length");
				var made = new byte[to.Length];
				map(from.ToArray(), 0, made, 0);
				System.MemoryExtensions.CopyTo(made, to);
			}
		}
	}
	public abstract partial class X448 {
		public abstract partial class Elligator2 {
			public static void MapSumToSubgroup(System.ReadOnlySpan<byte> fes, System.Span<byte> r) => Map(fes, r, PointSize * 2, MapSumToSubgroup);
			public static void MapToSubgroup(System.ReadOnlySpan<byte> fe, System.Span<byte> r) => Map(fe, r, PointSize, MapToSubgroup);
			static void Map(System.ReadOnlySpan<byte> from, System.Span<byte> to, int size, System.Action<byte[], int, byte[], int> map) {
				if (from.Length != size || to.Length != PointSize) throw new System.ArgumentException("invalid length");
				var made = new byte[to.Length];
				map(from.ToArray(), 0, made, 0);
				System.MemoryExtensions.CopyTo(made, to);
			}
		}
	}
}
namespace Org.BouncyCastle.Math.EC.Rfc8032 {
	public abstract partial class Ed25519 {
		public abstract partial class Elligator2 {
			public static void MapSumToSubgroup(System.ReadOnlySpan<byte> fes, System.Span<byte> r) => Map(fes, r, 32 * 2, MapSumToSubgroup);
			public static void MapToSubgroup(System.ReadOnlySpan<byte> fe, System.Span<byte> r) => Map(fe, r, 32, MapToSubgroup);
			static void Map(System.ReadOnlySpan<byte> from, System.Span<byte> to, int size, System.Action<byte[], int, byte[], int> map) {
				if (from.Length != size || to.Length != PublicKeySize) throw new System.ArgumentException("invalid length");
				var made = new byte[to.Length];
				map(from.ToArray(), 0, made, 0);
				System.MemoryExtensions.CopyTo(made, to);
			}
		}
	}
	public abstract partial class Ed448 {
		public abstract partial class Elligator2 {
			public static void MapSumToSubgroup(System.ReadOnlySpan<byte> fes, System.Span<byte> r) => Map(fes, r, 56 * 2, MapSumToSubgroup);
			public static void MapToSubgroup(System.ReadOnlySpan<byte> fe, System.Span<byte> r) => Map(fe, r, 56, MapToSubgroup);
			static void Map(System.ReadOnlySpan<byte> from, System.Span<byte> to, int size, System.Action<byte[], int, byte[], int> map) {
				if (from.Length != size || to.Length != PublicKeySize) throw new System.ArgumentException("invalid length");
				var made = new byte[to.Length];
				map(from.ToArray(), 0, made, 0);
				System.MemoryExtensions.CopyTo(made, to);
			}
		}
	}
}
