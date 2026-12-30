using System;
using System.Buffers.Binary;
using System.Numerics;
namespace Org.BouncyCastle.Math {
	public partial class BigInteger : Org.BouncyCastle.Sharpen.Comparable<BigInteger> {
		static readonly Random Random_ = new Org.BouncyCastle.Security.SecureRandom();
		static void Fill(Random random, Span<byte> into) { byte[] b = new byte[into.Length]; random.NextBytes(b); b.CopyTo(into); }
		static void Fill(Random random, byte[] into) => random.NextBytes(into);
		static class Raw {
			internal static class Mod {
				public static uint Inverse32(uint d) { uint x = d; for (int i = 0; i < 4; i++) x *= 2 - d * x; return x; }
				public static ulong Inverse64(ulong d) { ulong x = d; for (int i = 0; i < 5; i++) x *= 2 - d * x; return x; }
			}
			internal static class Nat {
				public static int GetLengthForBits(int bits) => (bits + 31) / 32;
				public static uint[] Create(int n) => new uint[n];
				public static uint[] FromBigInteger(int bits, BigInteger x) { uint[] z = Create(GetLengthForBits(bits)); FromBigInteger(bits, x, z); return z; }
				public static void FromBigInteger(int bits, BigInteger x, Span<uint> z) { z.Clear(); byte[] b = x.ToByteArrayUnsigned(); for (int i = 0; i < b.Length; i++) z[i / 4] |= (uint)b[b.Length - 1 - i] << 8 * (i % 4); }
				public static BigInteger ToBigInteger(int len, ReadOnlySpan<uint> x) { byte[] b = new byte[4 * len]; for (int i = 0; i < b.Length; i++) b[b.Length - 1 - i] = (byte)(x[i / 4] >> 8 * (i % 4)); return new BigInteger(1, b); }
				public static BigInteger ToBigInteger(int len, uint[] x) => ToBigInteger(len, x.AsSpan());
				public static uint MulWordAddTo(int len, uint x, ReadOnlySpan<uint> y, Span<uint> z) { ulong c = 0; for (int i = 0; i < len; i++) { c += (ulong)x * y[i] + z[i]; z[i] = (uint)c; c >>= 32; } return (uint)c; }
				public static uint MulWordAddTo(int len, uint x, uint[] y, int yOff, uint[] z, int zOff) => MulWordAddTo(len, x, y.AsSpan(yOff), z.AsSpan(zOff));
			}
		}
		static class Integers {
			public static int PopCount(int i) => BitOperations.PopCount((uint)i);
			public static int PopCount(uint i) => BitOperations.PopCount(i);
			public static int BitLength(int i) => 32 - BitOperations.LeadingZeroCount((uint)i);
			public static int BitLength(uint i) => 32 - BitOperations.LeadingZeroCount(i);
		}
		static class Arrays {
			public static uint[] Clone(uint[] a) => (uint[])a.Clone();
			public static void ValidateBuffer(byte[] b) => ArgumentNullException.ThrowIfNull(b);
			public static void ValidateSegment(byte[] b, int off, int len) => _ = new ArraySegment<byte>(b, off, len);
			public static bool AreAllZeroes(byte[] b, int off, int len) => !b.AsSpan(off, len).ContainsAnyExcept((byte)0);
		}

		static class Pack {
			static uint Low(ReadOnlySpan<byte> b, bool big) { uint n = 0; for (int i = 0; i < b.Length; i++) n |= (uint)b[i] << 8 * (big ? b.Length - 1 - i : i); return n; }
			public static uint BE_To_UInt32_Low(byte[] b, int off, int len) => Low(b.AsSpan(off, len), true);
			public static uint BE_To_UInt32_Low(ReadOnlySpan<byte> b) => Low(b, true);
			public static uint LE_To_UInt32_Low(byte[] b, int off, int len) => Low(b.AsSpan(off, len), false);
			public static uint LE_To_UInt32_Low(ReadOnlySpan<byte> b) => Low(b, false);
			public static uint LE_To_UInt32(byte[] b, int off) => BinaryPrimitives.ReadUInt32LittleEndian(b.AsSpan(off));
			public static uint LE_To_UInt32(ReadOnlySpan<byte> b, int off) => BinaryPrimitives.ReadUInt32LittleEndian(b[off..]);
			public static void BE_To_UInt32(byte[] b, int off, uint[] n, int at, int count) => BE_To_UInt32(b.AsSpan(off), n.AsSpan(at, count));
			public static void BE_To_UInt32(ReadOnlySpan<byte> b, Span<uint> n) { for (int i = 0; i < n.Length; i++) n[i] = BinaryPrimitives.ReadUInt32BigEndian(b[(4 * i)..]); }
			public static void UInt32_To_BE(uint n, byte[] b, int off) => BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(off), n);
			public static void UInt32_To_BE(uint n, Span<byte> b) => BinaryPrimitives.WriteUInt32BigEndian(b, n);
		}
	}
}
namespace Org.BouncyCastle.Sharpen {
	using Org.BouncyCastle.Math;
	/// <summary>What Java has as methods and constants. A call finds these where the class has a property of the name.</summary>
	public static class JavaBigInteger {
		extension(BigInteger) {
			public static BigInteger ZERO => BigInteger.Zero;
			public static BigInteger ONE => BigInteger.One;
			public static BigInteger TWO => BigInteger.Two;
			public static BigInteger TEN => BigInteger.Ten;
		}
		public static int BitCount(this BigInteger n) => n.BitCount;
		public static int BitLength(this BigInteger n) => n.BitLength;
		public static int Signum(this BigInteger n) => n.SignValue;
		public static int IntValue(this BigInteger n) => n.IntValue;
		public static int IntValueExact(this BigInteger n) => n.IntValueExact;
		public static long LongValue(this BigInteger n) => n.LongValue;
		public static long LongValueExact(this BigInteger n) => n.LongValueExact;
	}
	public static class NetTypes {
		/// <summary>The parameters without a random generator around them.</summary>
		internal static T WithoutRandom<T>(global::Org.BouncyCastle.Crypto.ICipherParameters parameters) where T : class =>
			(parameters is global::Org.BouncyCastle.Crypto.Parameters.ParametersWithRandom r ? r.Parameters : parameters) as T ?? throw new System.ArgumentException("expected " + typeof(T).Name, nameof(parameters));
		public static global::Org.BouncyCastle.Asn1.Asn1OctetString ToOctets(byte[] b) => b == null ? null : new global::Org.BouncyCastle.Asn1.DerOctetString(b);
		public static global::Org.BouncyCastle.Asn1.DerBitString ToBits(byte[] b) => b == null ? null : new global::Org.BouncyCastle.Asn1.DerBitString(b);
		public static global::Org.BouncyCastle.Asn1.DerInteger ToInteger(global::Org.BouncyCastle.Math.BigInteger n) => n == null ? null : new global::Org.BouncyCastle.Asn1.DerInteger(n);
		public static byte[] ToBytes(global::Org.BouncyCastle.Asn1.Asn1OctetString s) => s?.GetOctets();
		public static byte[] ToBytes(global::Org.BouncyCastle.Asn1.DerBitString s) => s?.GetOctets();
		public static global::Org.BouncyCastle.Math.BigInteger ToBigInteger(global::Org.BouncyCastle.Asn1.DerInteger n) => n?.Value;
		public static System.DateTime ToDateTime(Date d) => System.DateTime.UnixEpoch.AddMilliseconds(d.GetTime());
		public static System.DateTime? ToNullableDateTime(Date d) => d == null ? null : ToDateTime(d);
		public static Date ToDate(System.DateTime d) => new((d.ToUniversalTime().Ticks - System.DateTime.UnixEpoch.Ticks) / System.TimeSpan.TicksPerMillisecond);
		public static Date ToDate(System.DateTime? d) => d == null ? null : ToDate(d.Value);
	}
}
namespace Org.BouncyCastle.Sharpen {
	public static class JavaRandom {
		public static int NextInt(this System.Random r) => r is Org.BouncyCastle.Security.SecureRandom s ? s.NextInt() : (int)r.NextInt64(int.MinValue, int.MaxValue + 1L);
		public static long NextLong(this System.Random r) { if (r is Org.BouncyCastle.Security.SecureRandom s) return s.NextLong(); byte[] b = new byte[8]; r.NextBytes(b); return System.BitConverter.ToInt64(b); }
		public static int NextInt(this System.Random r, int n) => r.Next(n);
		public static bool NextBoolean(this System.Random r) => r.Next(2) == 1;
		public static void SetSeed(this System.Random r, long seed) { }
	}
}
