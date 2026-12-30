using System;
using System.Collections.Generic;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;
namespace Org.BouncyCastle.Crypto.Prng.Drbg {
partial class HashSP800Drbg {
	public void Reseed(ReadOnlySpan<byte> additionalInput) {
		var additionalInput_ = additionalInput.ToArray();
		Reseed(additionalInput_);
	}
	private void DoHash(ReadOnlySpan<byte> input, Span<byte> output) {
		var input_ = input.ToArray();
		var output_ = output.ToArray();
		DoHash(input_, output_);
		output_.CopyTo(output);
	}
}
}
