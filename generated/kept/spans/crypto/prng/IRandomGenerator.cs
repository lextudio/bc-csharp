using System;
namespace Org.BouncyCastle.Crypto.Prng {
partial interface IRandomGenerator {
	void AddSeedMaterial(ReadOnlySpan<byte> seed) {
		var seed_ = seed.ToArray();
		AddSeedMaterial(seed_);
	}
	void NextBytes(Span<byte> bytes) {
		var bytes_ = bytes.ToArray();
		NextBytes(bytes_);
		bytes_.CopyTo(bytes);
	}
}
}
