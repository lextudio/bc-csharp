using System;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Prng;
namespace Org.BouncyCastle.Security {
	/// <summary>With the surface of the published class; without a generator it takes what .NET has.</summary>
	public partial class SecureRandom : Random {
		protected readonly IRandomGenerator generator;
		public SecureRandom() : base(0) { }
		public SecureRandom(IRandomGenerator generator) : base(0) => this.generator = generator;
		internal static readonly SecureRandom ArbitraryRandom = new SecureRandom();
		public static void Fill(Span<byte> buffer, SecureRandom secureRandom) => secureRandom.NextBytes(buffer);
		public static byte[] GetNextBytes(SecureRandom secureRandom, int length) {
			byte[] result = new byte[length];
			secureRandom.NextBytes(result);
			return result;
		}
		public virtual byte[] GenerateSeed(int length) => RandomNumberGenerator.GetBytes(length);
		public virtual void GenerateSeed(Span<byte> seed) => RandomNumberGenerator.Fill(seed);
		public virtual void SetSeed(byte[] seed) => generator?.AddSeedMaterial(seed);
		public virtual void SetSeed(Span<byte> seed) => generator?.AddSeedMaterial(seed.ToArray());
		public virtual void SetSeed(long seed) => generator?.AddSeedMaterial(seed);
		public override int Next() {
			for (;;) if ((NextInt() & int.MaxValue) is var i && i != int.MaxValue) return i;
		}
		public override int Next(int maxValue) {
			ArgumentOutOfRangeException.ThrowIfNegative(maxValue);
			if (maxValue < 2) return 0;
			if ((maxValue & maxValue - 1) == 0) return (int)((long)maxValue * (NextInt() & int.MaxValue) >> 31);
			for (;;) {
				int bits = NextInt() & int.MaxValue, result = bits % maxValue;
				if (bits - result + (maxValue - 1) >= 0) return result;
			}
		}
		public override int Next(int minValue, int maxValue) {
			if (maxValue <= minValue) return maxValue == minValue ? minValue : throw new ArgumentOutOfRangeException(nameof(minValue), "cannot be greater than maxValue");
			if (maxValue - minValue > 0) return minValue + Next(maxValue - minValue);
			for (;;) if (NextInt() is var i && i >= minValue && i < maxValue) return i;
		}
		public override void NextBytes(byte[] buf) {
			ArgumentNullException.ThrowIfNull(buf);
			if (generator != null) generator.NextBytes(buf); else RandomNumberGenerator.Fill(buf);
		}
		public virtual void NextBytes(byte[] buf, int off, int len) {
			ArgumentNullException.ThrowIfNull(buf);
			if ((off | len | buf.Length - off - len) < 0) throw new ArgumentOutOfRangeException(nameof(off));
			if (generator != null) generator.NextBytes(buf, off, len); else RandomNumberGenerator.Fill(buf.AsSpan(off, len));
		}
		public override void NextBytes(Span<byte> buffer) {
			byte[] b = new byte[buffer.Length];
			NextBytes(b);
			b.CopyTo(buffer);
		}
		// The base class draws these from its own generator, which is not a secure one
		public override long NextInt64() {
			for (;;) if ((NextLong() & long.MaxValue) is var i && i != long.MaxValue) return i;
		}
		public override long NextInt64(long maxValue) {
			ArgumentOutOfRangeException.ThrowIfNegative(maxValue);
			if (maxValue < 2) return 0;
			if ((maxValue & maxValue - 1) == 0) return NextLong() & maxValue - 1;
			for (;;) {
				long bits = NextLong() & long.MaxValue, result = bits % maxValue;
				if (bits - result + (maxValue - 1) >= 0) return result;
			}
		}
		public override long NextInt64(long minValue, long maxValue) {
			if (maxValue <= minValue) return maxValue == minValue ? minValue : throw new ArgumentOutOfRangeException(nameof(minValue), "cannot be greater than maxValue");
			if (maxValue - minValue > 0) return minValue + NextInt64(maxValue - minValue);
			for (;;) if (NextLong() is var i && i >= minValue && i < maxValue) return i;
		}
		public override float NextSingle() => ((uint)NextInt() >> 8) * (1.0f / (1 << 24));
		protected override double Sample() => NextDouble();
		public override double NextDouble() => ((ulong)NextLong() >> 11) * (1.0 / (1L << 53));
		/// <summary>As in Java.</summary>
		public virtual string GetAlgorithm() => ".NET";
		public virtual int NextInt() { byte[] b = new byte[4]; NextBytes(b); return System.Buffers.Binary.BinaryPrimitives.ReadInt32BigEndian(b); }
		public virtual long NextLong() { byte[] b = new byte[8]; NextBytes(b); return System.Buffers.Binary.BinaryPrimitives.ReadInt64BigEndian(b); }
	}
}
